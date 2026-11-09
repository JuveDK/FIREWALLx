# 📍 Ubicación de Dependencias y Compilación

Para ahorrar espacio en disco y evitar descargas repetidas de dependencias y herramientas, todas las librerías, enlazadores y paquetes compartidos se encuentran centralizados en la carpeta padre:

📁 **`D:\PROYECTOS IA\aplicaciones necesarias\`**

---

### 📦 Qué contiene esa carpeta:
1. **`zig_binutils\`**: Enlazadores `dlltool.exe`, `ar.exe`, `gcc.exe`, etc.
2. **`winlibs\`**: Librerías estáticas de Windows para Rust (`libshlwapi.a`, `libopengl32.a`, etc.).
3. **`cargo_cache\`**: Caché unificado de crates descargados (`crates.io`).
4. **`rustup_toolchains\`**: Toolchains locales.

---

### ⚙️ Cómo compilar este proyecto usando las dependencias compartidas:

Puedes usar las siguientes variables antes de compilar con Cargo:

```cmd
set "PATH=D:\PROYECTOS IA\aplicaciones necesarias\zig_binutils;%PATH%"
set "RUSTFLAGS=-L native=D:\PROYECTOS IA\aplicaciones necesarias\winlibs"
set "CARGO_HOME=D:\PROYECTOS IA\aplicaciones necesarias\cargo_cache"
cargo build
```

> **Nota:** Los ejecutables generados se encuentran resguardados en la carpeta `bin\` de este proyecto.
