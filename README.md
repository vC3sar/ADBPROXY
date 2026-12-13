# Proxy/capturador ADB

Este proyecto implementa un proxy TCP transparente entre un cliente ADB y el
servidor ADB. Reenvía los bytes sin modificarlos y guarda:

- `client-to-adb.raw`: todo lo que envió el programa hacia ADB.
- `adb-to-client.raw`: todas las respuestas y datos recibidos.
- `events.jsonl`: eventos por lectura, hashes SHA-256 y decodificación
  best-effort de comandos smart-socket y paquetes de transporte ADB.

Los `.raw` son la captura exacta. `events.jsonl` es un índice; una lectura de
TCP no necesariamente coincide con un paquete lógico de ADB.

## Uso en Windows

1. Arranca el servidor ADB normal en el puerto `5037`:

   ```powershell
   adb start-server
   ```

2. Arranca el proxy:

   ```powershell
   py .\adb_proxy.py --listen-port 5038
   ```

3. Apunta el programa o cliente ADB al puerto `5038`. Para probarlo con el
   ejecutable de ADB:

   ```powershell
   adb -P 5038 devices -l
   ```

   Si el programa admite variables de entorno, prueba:

   ```powershell
   $env:ANDROID_ADB_SERVER_PORT = "5038"
   $env:ADB_SERVER_PORT = "5038"
   .\programa.exe
   ```

Cada conexión crea una carpeta nueva dentro de `captures`.

Si el programa no permite cambiar el puerto y siempre usa `localhost:5037`,
puedes mover el servidor ADB real a otro puerto y dejar el proxy en `5037`:

```powershell
adb -P 5039 kill-server
adb -P 5039 start-server
py .\adb_proxy.py --listen-port 5037 --adb-port 5039
```

## Importante

Esta herramienta captura el protocolo ADB entre el programa y `adb server`.
No captura automáticamente el tráfico IP que una aplicación genera dentro del
dispositivo. Para eso se necesita una captura separada en el dispositivo o en
su interfaz de red, por ejemplo mediante `tcpdump`/Wireshark y, si corresponde,
un proxy HTTP(S).

Los registros pueden contener comandos, rutas, datos de shell, archivos,
tokens de autenticación y otra información sensible. Protégelos y elimínalos
cuando ya no sean necesarios.
