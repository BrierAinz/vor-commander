<picture><source media="(prefers-color-scheme: light)" srcset="./assets/hero-dia.svg"><img src="./assets/hero-noche.svg" width="100%" alt="Vör Commander · La puerta y el sello"></picture>

[English](./README.md) · [Instalar la beta de Windows ↓](#primer-minuto)

**Elige qué carpetas de Windows puede leer tu asistente de IA.**

Configura las carpetas en el servidor MCP local de Vör Commander. ChatGPT puede leer archivos en ellas. La prueba local muestra cómo se autoriza una sola escritura.

**Piloto privado.** [Instala la beta para Windows](#primer-minuto). ChatGPT solo tiene acceso de lectura. Cursor y VS Code siguen en pruebas.

<picture><source media="(max-width: 600px)" srcset="./assets/terminal-mobile.png"><img src="./assets/terminal.png" width="100%" alt="Dos pruebas locales superadas para preparar una escritura y aprobarla una sola vez"></picture>

[Pruebas locales](crates/vor-dispatch/src/lib.rs) · Preparar la operación deja el archivo intacto. El agente acepta la escritura firmada una vez y rechaza el segundo intento.

## Primer minuto

En Windows 10/11 con PowerShell 5.1 o posterior, descarga
`VorCommanderPilot-0.1.0-beta.4-win-x64.zip` desde
[GitHub Releases](https://github.com/BrierAinz/vor-commander/releases/tag/v0.1.0-beta.4).
Solo necesitas Rust y MSVC para compilar el código fuente. Ejecuta esta orden en la carpeta de descargas.

```powershell
Get-FileHash -Algorithm SHA256 .\VorCommanderPilot-0.1.0-beta.4-win-x64.zip | Select-Object -ExpandProperty Hash
```

Compara el resultado con el SHA-256 publicado en las notas de la versión.
Esta beta no ofrece la huella como descarga separada. Solo si coincide, sigue
desde el paso 2 de **Verify and install** en la [guía de instalación](docs/PILOT_INSTALLER_README.md).

## Cómo funciona

<p><picture><source media="(prefers-color-scheme: light)" srcset="./assets/architecture-es-dia.svg"><img src="./assets/architecture-es-noche.svg" width="100%" alt="Cliente → pasarela MCP → túnel → agente de Windows → archivos, terminal, navegador, procesos y Git"></picture></p>

Claude usa OAuth con PKCE. ChatGPT tiene acceso de lectura y Cursor y VS Code están en piloto. La pasarela autentica y limita las herramientas de cada sesión. Un túnel saliente usa gRPC con mTLS o WSS como alternativa. El agente vuelve a evaluar la política local y solo opera en las carpetas autorizadas.

<p><picture><source media="(prefers-color-scheme: light)" srcset="./assets/flow-dia.svg"><img src="./assets/flow-noche.svg" width="100%" alt="Preparar → firmar → confirmar"></picture></p>

El cliente pide `prepare_write`. El operador firma la solicitud exacta con Ed25519 y `commit_write` consume la aprobación. La firma vincula acción, destino, política, permiso, caducidad y un identificador de un solo uso. Se comprueba el SHA-256 antes y después de escribir, con reemplazo atómico y copia de respaldo. El límite por escritura es 1 MiB.

El agente inicia un túnel saliente mTLS con respaldo WSS. Comprueba la política en el equipo y restringe las rutas a las carpetas autorizadas. Rechaza `..`, enlaces simbólicos y uniones de Windows. El registro SQLite y su copia JSONL encadenan eventos por hash para detectar alteraciones. Los puntos de control firmados se guardan por separado.

## Capacidades y límites

- Consulta el estado con `commander_status`. Lee archivos con `read_file`, consulta Git con `git.status` y `git.diff`, y revisa procesos con `process.list` y `process.inspect`.
- La terminal usa `prepare_terminal` y `commit_terminal` con argumentos estructurados, un directorio permitido, un máximo de 120 segundos y hasta 512 KiB de salida MCP. `terminal.poll` y `terminal.cancel` operan sobre tus sesiones.
- Las verificaciones de solo lectura que coinciden exactamente con la lista permitida pueden ejecutarse sin firma. El modo estricto elimina esa excepción. La política de la aplicación no garantiza aislamiento a nivel del sistema operativo.
- La exploración de directorios, las búsquedas, la lectura por rangos y `prepare_edit` siguen en piloto. No se ofrece control general del escritorio ni ejecución remota sin identidad y trazabilidad.

## Próximos pasos

El plan incluye aprobaciones por política para operaciones de bajo riesgo, un adaptador local para Claude Desktop y aislamiento entre organizaciones. La disponibilidad del servicio alojado se consulta en [la web del proyecto](https://vorcommander.app).

## Compilación y seguridad

En Windows 10 u 11 se requiere Rust 1.96 y la cadena MSVC. Ejecuta `cargo build --workspace` y `cargo test --workspace`. Consulta la [referencia técnica en inglés](README.md#mcp-tools), el [modelo de amenazas](docs/THREAT_MODEL.md) y la [política de seguridad](SECURITY.md).

## Licencia y marca

El código se distribuye bajo [MPL-2.0](LICENSE). El nombre y el logotipo pertenecen a Brier Studios y se rigen por [TRADEMARKS.md](TRADEMARKS.md).
