use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions, NamedPipeServer, NamedPipeClient};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use anyhow::{Context, Result};
use crate::{IpcRequest, IpcResponse, IpcNotification, IpcServerMessage};

pub struct IpcServerHelper;

impl IpcServerHelper {
    pub fn create_pipe_server(pipe_name: &str) -> Result<NamedPipeServer> {
        ServerOptions::new()
            .first_pipe_instance(false)
            .max_instances(16)
            .create(pipe_name)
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
