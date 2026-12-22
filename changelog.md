# Changelog

## 1.0
- Version inicial del plugin **Rescue Win BitLocker**.
- Recoleccion automatica de claves de recuperacion de BitLocker en equipos Windows al conectarse (`hook_agentCoreIsStable`).
- Deteccion periodica de nuevos discos/unidades conectadas en el agente Windows (`modules_meshcore/rescbitlocker.js`).
- Almacenamiento persistente en `rescbitlocker_keys.json` dentro de `meshcentral-data`, conservando historico aunque un disco se desconecte.
- Panel de administracion en **Mi Servidor → Plugins** con busqueda, mostrar/ocultar, copiar, re-escanear y exportacion JSON/CSV.
- Pestana **BitLocker** dentro de cada dispositivo Windows.
