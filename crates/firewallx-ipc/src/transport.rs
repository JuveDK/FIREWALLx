use std::ffi::c_void;
use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions, NamedPipeServer, NamedPipeClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use anyhow::{Context, Result};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{BOOL, HLOCAL, LocalFree};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use crate::{IpcRequest, IpcResponse, IpcNotification, IpcServerMessage};

pub struct IpcServerHelper;

impl IpcServerHelper {
    /// Crea una instancia del Named Pipe Server rechazando clientes remotos (`reject_remote_clients(true)`)
    /// y aplicando un Security Descriptor local que permite conectar tanto a procesos elevados (High)
    /// como a `firewallx-tray.exe` / menú contextual del mismo usuario en integridad Media (`S:(ML;;NW;;;ME)`).
    pub fn create_pipe_server(pipe_name: &str) -> Result<NamedPipeServer> {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(false)
            .max_instances(16)
            .reject_remote_clients(true);

        // SDDL local: SYSTEM + Administrators (Full), Authenticated Users (Read/Write local),
        // Mandatory Label Medium Integrity (permite tray/menú contextual no elevados sin ERROR_ACCESS_DENIED).
        let sddl: Vec<u16> = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)S:(ML;;NW;;;ME)\0"
            .encode_utf16()
            .collect();
        let mut sd = PSECURITY_DESCRIPTOR::default();

        // SAFETY: `sddl` es UTF-16 terminado en nulo; `sd` se libera con `LocalFree` antes de retornar.
        let sd_ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .is_ok()
                && !sd.0.is_null()
        };

        if sd_ok {
            let mut sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: BOOL(0),
            };
            // SAFETY: `sa` y `sd.0` permanecen válidos durante `create_with_security_attributes_raw`.
            let created = unsafe {
                opts.create_with_security_attributes_raw(
                    pipe_name,
                    &mut sa as *mut SECURITY_ATTRIBUTES as *mut c_void,
                )
            };
            unsafe {
                let _ = LocalFree(HLOCAL(sd.0));
            }
            return created.context("Fallo al crear Named Pipe Server con Security Descriptor local");
        }

        opts.create(pipe_name)
            .context("Fallo al crear Named Pipe Server")
    }

    pub async fn read_request(pipe: &mut NamedPipeServer) -> Result<Option<IpcRequest>> {
        let mut len_buf = [0u8; 4];
        // Timeout de 30s para evitar que clientes que conectan sin enviar datos bloqueen la tarea
        let read_result = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            pipe.read_exact(&mut len_buf),
        ).await;
        match read_result {
            Ok(Ok(_)) => {},
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                // Timeout — el cliente conectó pero no envió datos en 30s
                return Ok(None);
            }
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > 10 * 1024 * 1024 {
            anyhow::bail!("Payload demasiado grande: {} bytes", len);
        }
        let mut buf = vec![0u8; len];
        pipe.read_exact(&mut buf).await?;
        let req: IpcRequest = serde_json::from_slice(&buf)?;
        Ok(Some(req))
    }

    pub async fn write_response(pipe: &mut NamedPipeServer, resp: &IpcResponse) -> Result<()> {
        let msg = IpcServerMessage::Response(resp.clone());
        let buf = serde_json::to_vec(&msg)?;
        let len = (buf.len() as u32).to_be_bytes();
        pipe.write_all(&len).await?;
        pipe.write_all(&buf).await?;
        pipe.flush().await?;
        Ok(())
    }

    pub async fn write_notification(pipe: &mut NamedPipeServer, notif: &IpcNotification) -> Result<()> {
        let msg = IpcServerMessage::Notification(notif.clone());
        let buf = serde_json::to_vec(&msg)?;
        let len = (buf.len() as u32).to_be_bytes();
        pipe.write_all(&len).await?;
        pipe.write_all(&buf).await?;
        pipe.flush().await?;
        Ok(())
    }
}

pub struct IpcClientHelper;

impl IpcClientHelper {
    pub async fn connect(pipe_name: &str) -> Result<NamedPipeClient> {
        let client = ClientOptions::new().open(pipe_name).context("No se pudo conectar al servicio FirewallX")?;
        Ok(client)
    }

    pub async fn read_server_message(client: &mut NamedPipeClient) -> Result<Option<IpcServerMessage>> {
        let mut len_buf = [0u8; 4];
        match client.read_exact(&mut len_buf).await {
            Ok(_) => {},
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > 10 * 1024 * 1024 {
            anyhow::bail!("Payload demasiado grande: {} bytes", len);
        }
        let mut resp_buf = vec![0u8; len];
        client.read_exact(&mut resp_buf).await?;
        let msg: IpcServerMessage = serde_json::from_slice(&resp_buf)?;
        Ok(Some(msg))
    }

    pub async fn send_request_raw(client: &mut NamedPipeClient, req: &IpcRequest) -> Result<()> {
        let buf = serde_json::to_vec(req)?;
        let len = (buf.len() as u32).to_be_bytes();
        client.write_all(&len).await?;
        client.write_all(&buf).await?;
        client.flush().await?;
        Ok(())
    }

    pub async fn send_request(client: &mut NamedPipeClient, req: &IpcRequest) -> Result<IpcResponse> {
        Self::send_request_raw(client, req).await?;

        loop {
            match Self::read_server_message(client).await? {
                Some(IpcServerMessage::Response(resp)) => return Ok(resp),
                Some(IpcServerMessage::Notification(_notif)) => {
                    // Ignora notificaciones intermedias si el llamante espera respuesta síncrona
                    continue;
                }
                None => anyhow::bail!("Conexión con el servidor cerrada inesperadamente"),
            }
        }
    }
}
