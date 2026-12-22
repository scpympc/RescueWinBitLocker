/**
 * @description Modulo de agente MeshCore para Rescue Win BitLocker (Windows)
 * Recolecta automaticamente las claves de recuperacion de BitLocker de todos los
 * volumenes conectados y vuelve a escanear cuando se conecta una nueva unidad.
 */
'use strict';

var obj = {};
var lastDriveSignature = '';
var scanInProgress = false;
var watcherTimer = null;

function isWindows() {
    return (typeof process !== 'undefined' && process.platform === 'win32');
}

function getMeshAgent() {
    try {
        return require('MeshAgent');
    } catch (ex) {
        return null;
    }
}

function getHostname() {
    try {
        return require('os').hostname();
    } catch (ex) {
        return '';
    }
}

function sendToServer(payload) {
    try {
        var agent = getMeshAgent();
        if (agent && typeof agent.SendCommand === 'function') {
            agent.SendCommand(payload);
            return true;
        }
    } catch (ex) { }
    return false;
}

function sendDebug(message) {
    sendToServer({
        action: 'plugin',
        plugin: 'rescbitlocker',
        pluginaction: 'debugLog',
        hostname: getHostname(),
        timestamp: new Date().toISOString(),
        message: String(message || '')
    });
}

function runPowerShell(script, callback) {
    var done = false;
    function finish(err, stdout, stderr) {
        if (done) return;
        done = true;
        callback(err, stdout || '', stderr || '');
    }

    try {
        var child_process = require('child_process');
        var exe = (process.env && process.env.SystemRoot)
            ? (process.env.SystemRoot + '\\System32\\WindowsPowerShell\\v1.0\\powershell.exe')
            : 'powershell.exe';
        var args = [
            '-NoProfile',
            '-NonInteractive',
            '-ExecutionPolicy',
            'Bypass',
            '-Command',
            script
        ];

        var child = child_process.execFile(exe, args);
        if (!child || !child.stdout) {
            finish(new Error('execFile did not return a child process'), '', '');
            return;
        }

        var outChunks = '';
        var errChunks = '';

        var timer = setTimeout(function () {
            try { if (child.kill) child.kill(); } catch (ex) { }
            finish(new Error('PowerShell timeout'), outChunks, errChunks);
        }, 60000);

        child.stdout.on('data', function (chunk) {
            try { outChunks += chunk.toString(); } catch (ex) { }
        });

        if (child.stderr) {
            child.stderr.on('data', function (chunk) {
                try { errChunks += chunk.toString(); } catch (ex) { }
            });
        }

        child.on('exit', function (code) {
            clearTimeout(timer);
            finish(code === 0 ? null : new Error('Exit code ' + code), outChunks, errChunks);
        });
    } catch (ex) {
        finish(ex, '', '');
    }
}

function collectAndSendKeys() {
    if (!isWindows() || scanInProgress) return;
    scanInProgress = true;

    // Script PowerShell compatible con Windows 10/11 y Server.
    // 1. Intenta Get-BitLockerVolume para todos los volumenes.
    // 2. Si algun volumen no devolvio protector, hace fallback con manage-bde -protectors -get.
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
        "    if ($prots.Count -eq 0 -and $v.MountPoint) { " +
        "      $mbOut = manage-bde -protectors -get $v.MountPoint 2>$null; " +
        "      if ($mbOut) { " +
        "        $curId = ''; " +
        "        foreach ($line in $mbOut) { " +
        "          if ($line -match '(\\{[0-9A-Fa-f\\-]+\\})') { $curId = $matches[1]; } " +
        "          if ($line -match '([0-9]{6}(?:-[0-9]{6}){7})') { " +
        "            $prots += [PSCustomObject]@{ id = [string]$curId; recoveryPassword = [string]$matches[1] }; " +
        "            $curId = ''; " +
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

    runPowerShell(psScript, function (err, stdout, stderr) {
        scanInProgress = false;
        var trimmed = (stdout || '').trim();
        if (!trimmed) {
            sendDebug('Salida vacia de PowerShell. Error: ' + (err ? err.message : 'ninguno') + ' Stderr: ' + (stderr || '').slice(0, 300));
            return;
        }

        var startIdx = trimmed.indexOf('[');
        var objIdx = trimmed.indexOf('{');
        var jsonStart = -1;
        if (startIdx >= 0 && objIdx >= 0) {
            jsonStart = Math.min(startIdx, objIdx);
        } else {
            jsonStart = Math.max(startIdx, objIdx);
        }
        if (jsonStart < 0) {
            sendDebug('No se encontro JSON en salida de PowerShell: ' + trimmed.slice(0, 300));
            return;
        }

        var parsed;
        try {
            parsed = JSON.parse(trimmed.slice(jsonStart));
        } catch (ex) {
            sendDebug('Error parseando JSON de BitLocker: ' + ex.message);
            return;
        }

        var volumes = Array.isArray(parsed) ? parsed : (parsed ? [parsed] : []);
        sendToServer({
            action: 'plugin',
            plugin: 'rescbitlocker',
            pluginaction: 'saveKeys',
            hostname: getHostname(),
            timestamp: new Date().toISOString(),
            volumes: volumes
        });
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
    watcherTimer = setInterval(checkForNewDrives, 120000);
}

obj.consoleaction = function (args, rights, sessionid, parent) {
    var cmd = '';
    if (typeof args === 'string') {
        cmd = args;
    } else if (args && args._ && args._.length > 0) {
        cmd = String(args._[0]);
    } else if (args && args.pluginaction) {
        cmd = String(args.pluginaction);
    }

    if (cmd === 'scan' || cmd === 'collectKeys') {
        collectAndSendKeys();
        return 'Escaneo de BitLocker iniciado.';
    }
    return '';
};

obj.serveraction = function (command, myparent, grandparent) {
    if (!command || command.plugin !== 'rescbitlocker') return;
    if (command.pluginaction === 'collectKeys' || command.pluginaction === 'scan') {
        collectAndSendKeys();
    }
};

function initialize() {
    if (!isWindows()) return;
    setTimeout(function () {
        checkForNewDrives();
        collectAndSendKeys();
        startWatcher();
    }, 8000);
}

initialize();

module.exports = obj;
