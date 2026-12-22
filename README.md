# Rescue Win BitLocker (Plugin para MeshCentral)

Plugin para **MeshCentral** que recoge y almacena automáticamente las claves de recuperación de **BitLocker** de los equipos **Windows** añadidos al servidor, así como de cualquier nuevo disco o unidad que se conecte posteriormente.

## Características

- **Recolección automática al conectar**: Cuando un agente Windows se conecta y su núcleo está estable (`hook_agentCoreIsStable`), el servidor solicita las claves de recuperación de todos sus volúmenes.
- **Detección de discos nuevos**: El módulo del agente (`modules_meshcore/rescbitlocker.js`) comprueba periódicamente si se ha conectado una nueva unidad y envía automáticamente sus claves al servidor.
- **Histórico seguro**: Si un disco externo se desconecta más tarde, su clave **no se borra**; queda marcada como *Desconectado* con su última fecha de comprobación.
- **Panel en el apartado de Plugins**: Desde **Mi Servidor → Plugins**, los administradores pueden ver todas las claves guardadas, buscar, mostrar/ocultar, copiar al portapapeles, re-escanear equipos online, eliminar registros y exportar a **JSON** o **CSV**.
- **Pestaña por equipo**: Cada equipo Windows dispone además de una pestaña **BitLocker** con sus claves registradas y un botón para forzar un escaneo inmediato.

## Estructura del plugin

```text
RescueWinBitLocker/
├── config.json                     # Manifiesto del plugin
├── rescbitlocker.js                # Lógica de servidor y hooks de interfaz web
├── modules_meshcore/
│   └── rescbitlocker.js            # Módulo que se ejecuta en el agente Windows
├── views/
│   └── admin.handlebars            # Panel de administración en Plugins
├── changelog.md
└── README.md
```

## Instalación

1. Asegúrate de tener los plugins habilitados en `meshcentral-data/config.json`:
   ```json
   {
     "settings": {
       "plugins": {
         "enabled": true
       }
     }
   }
   ```
2. Copia esta carpeta dentro de `meshcentral-data/plugins/rescbitlocker/` (o instálalo desde la URL de `config.json` en la sección **Plugins** de MeshCentral).
3. Reinicia el servidor de MeshCentral.
4. En **Mi Servidor → Plugins**, abre el panel de administración de **Rescue Win BitLocker**.

## Almacenamiento

Las claves se guardan automáticamente en:

```text
meshcentral-data/rescbitlocker_keys.json
```

> **Importante de seguridad**: Este archivo contiene claves sensibles de recuperación de BitLocker. Asegúrate de que el directorio `meshcentral-data` tenga permisos restringidos y esté incluido en tus copias de seguridad cifradas.
