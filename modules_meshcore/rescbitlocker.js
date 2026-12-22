/**
 * @description Modulo de agente MeshCore para Rescue Win BitLocker (Windows)
 * Recolecta automaticamente las claves de recuperacion de BitLocker de todos los
 * volumenes conectados y vuelve a escanear cuando se conecta una nueva unidad.
 */
'use strict';

var mesh;
var obj = {};
var lastDriveSignature = '';
var scanInProgress = false;
var watcherTimer = null;

function isWindows() {
    return (typeof process !== 'undefined' && process.platform === 'win32');
}

function getHostname() {
    try {
        return require('os').hostname();
    } catch (ex) {
        return '';
    }
}

function runPowerShell(script, callback) {
    try {
        var child_process = require('child_process');
        var args = [
            '-NoProfile',
            '-NonInteractive',
            '-ExecutionPolicy',
            'Bypass',
            '-Command',
            script
        ];
        child_process.execFile('powershell.exe', args, { timeout: 60000, maxBuffer: 4 * 1024 * 1024 }, function (err, stdout, stderr) {
            callback(err, stdout ? stdout.toString() : '', stderr ? stderr.toString() : '');
        });
    } catch (ex) {
        callback(ex, '', '');
    }
}

function collectAndSendKeys() {
    if (!isWindows() || scanInProgress) return;
    scanInProgress = true;

    // Script PowerShell compatible con Windows 10/11 y Server.
    // Usa Get-BitLockerVolume y captura todas las claves RecoveryPassword.
    var psScript =
        "$ErrorActionPreference = 'SilentlyContinue'; " +
        "$results = @(); " +
        "$vols = Get-BitLockerVolume; " +
        "if ($vols) { " +
        "  foreach ($v in $vols) { " +
        "    $prots = @(); " +
        "    if ($v.KeyProtector) { " +
        "      foreach ($p in $v.KeyProtector) { " +
        "        if ($p.KeyProtectorType -eq 'RecoveryPassword' -and $p.RecoveryPassword) { " +
        "          $prots += [PSCustomObject]@{ " +
        "            id = [string]$p.KeyProtectorId; " +
        "            recoveryPassword = [string]$p.RecoveryPassword " +
        "          } " +
        "        } " +
        "      } " +
        "    } " +
        "    $results += [PSCustomObject]@{ " +
        "      mountPoint = [string]$v.MountPoint; " +
        "      volumeId = [string]$v.VolumeType + ':' + [string]$v.MountPoint; " +
        "      volumeType = [string]$v.VolumeType; " +
        "      encryptionMethod = [string]$v.EncryptionMethod; " +
        "      protectionStatus = [string]$v.ProtectionStatus; " +
        "      volumeStatus = [string]$v.VolumeStatus; " +
        "      protectors = $prots " +
        "    } " +
        "  } " +
        "} " +
        "$json = @($results) | ConvertTo-Json -Depth 4 -Compress; " +
        "if (-not $json) { $json = '[]' }; " +
        "Write-Output $json";

    runPowerShell(psScript, function (err, stdout) {
        scanInProgress = false;
        if (err && !stdout) return;

        var trimmed = (stdout || '').trim();
        if (!trimmed) return;

        // Extraer el JSON en caso de que PowerShell imprima lineas extra
        var startIdx = trimmed.indexOf('[');
        var objIdx = trimmed.indexOf('{');
        var jsonStart = -1;
        if (startIdx >= 0 && objIdx >= 0) {
            jsonStart = Math.min(startIdx, objIdx);
        } else {
            jsonStart = Math.max(startIdx, objIdx);
        }
        if (jsonStart < 0) return;

        var jsonText = trimmed.slice(jsonStart);
        var parsed;
        try {
            parsed = JSON.parse(jsonText);
        } catch (ex) {
            return;
        }

        var volumes = Array.isArray(parsed) ? parsed : (parsed ? [parsed] : []);
        if (volumes.length === 0) return;

        try {
            if (mesh && typeof mesh.SendCommand === 'function') {
                mesh.SendCommand({
                    action: 'plugin',
                    plugin: 'rescbitlocker',
                    pluginaction: 'saveKeys',
                    hostname: getHostname(),
                    timestamp: new Date().toISOString(),
                    volumes: volumes
                });
            }
        } catch (ex) { }
    });
}

function checkForNewDrives() {
    if (!isWindows() || scanInProgress) return;

    var psDrives =
        "$d = (Get-PSDrive -PSProvider FileSystem | Select-Object -ExpandProperty Name | Sort-Object) -join ','; " +
        "Write-Output $d";

    runPowerShell(psDrives, function (err, stdout) {
        if (err) return;
        var sig = (stdout || '').trim().toUpperCase();
        if (!sig) return;

        if (lastDriveSignature === '') {
            lastDriveSignature = sig;
            return;
        }

        if (sig !== lastDriveSignature) {
            var oldDrives = lastDriveSignature.split(',');
            var newDrives = sig.split(',');
            lastDriveSignature = sig;

            // Comprobar si se ha conectado al menos una unidad nueva
            var added = false;
            for (var i = 0; i < newDrives.length; i++) {
                if (oldDrives.indexOf(newDrives[i]) === -1) {
                    added = true;
                    break;
                }
            }
            if (added) {
                setTimeout(collectAndSendKeys, 2000);
            }
        }
    });
}

function startWatcher() {
    if (!isWindows() || watcherTimer) return;
    // Comprobar cada 2 minutos si se ha conectado un disco nuevo
    watcherTimer = setInterval(checkForNewDrives, 120000);
}

obj.consoleaction = function (args, rights, sessionid, parent) {
    // Mantiene compatibilidad con llamadas desde consola de MeshCentral
    if (args && args._ && args._[0] === 'scan') {
        collectAndSendKeys();
        return 'Escaneo de BitLocker iniciado.';
    }
    return '';
};

obj.serveraction = function (command, myparent, grandparent) {
    if (!command || command.plugin !== 'rescbitlocker') return;
    if (command.pluginaction === 'collectKeys') {
        collectAndSendKeys();
    }
};

function initialize() {
    if (!isWindows()) return;
    setTimeout(function () {
        checkForNewDrives();
        collectAndSendKeys();
        startWatcher();
    }, 10000);
}

initialize();

module.exports = obj;
