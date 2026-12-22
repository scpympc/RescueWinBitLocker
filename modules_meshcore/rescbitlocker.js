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
    var tempFile = null;

    function cleanupTemp() {
        if (!tempFile) return;
        try {
            var fs = require('fs');
            if (fs.existsSync(tempFile)) fs.unlinkSync(tempFile);
        } catch (ex) { }
        tempFile = null;
    }

    function finish(err, stdout, stderr) {
        if (done) return;
        done = true;
        cleanupTemp();
        callback(err, stdout || '', stderr || '');
    }

    try {
        var fs = require('fs');
        var os = require('os');
        var child_process = require('child_process');
        var tmpDir = (os && typeof os.tmpdir === 'function') ? os.tmpdir() : ((process.env && process.env.TEMP) ? process.env.TEMP : 'C:\\Windows\\Temp');
        tempFile = tmpDir + '\\rbl_' + Date.now() + '_' + Math.floor(Math.random() * 100000) + '.ps1';
        fs.writeFileSync(tempFile, script, 'utf8');

        var exe = (process.env && process.env.SystemRoot)
            ? (process.env.SystemRoot + '\\System32\\WindowsPowerShell\\v1.0\\powershell.exe')
            : 'powershell.exe';
        var args = [
            '-NoProfile',
            '-NonInteractive',
            '-ExecutionPolicy',
            'Bypass',
            '-File',
            tempFile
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

    // Script PowerShell compatible con Windows 10/11 (incluido Device Encryption) y Server.
    // Estrategia en 3 capas para no perder ninguna clave de recuperacion:
    //   1. Get-BitLockerVolume (cmdlet estandar).
    //   2. WMI Win32_EncryptableVolume (detecta cifrado de dispositivo Win11 aunque este "Off" o en espera).
    //   3. manage-bde -protectors -get <unidad> para TODAS las unidades de disco sin clave detectada.
    var psScript =
        "$ErrorActionPreference = 'SilentlyContinue'; " +
        "$map = @{}; " +
        "function Ensure-Vol($mp) { " +
        "  $k = ([string]$mp).Trim().TrimEnd('\\').ToUpper(); " +
        "  if (-not $k) { return $null }; " +
        "  if ($k -notmatch ':$') { $k = $k + ':' }; " +
        "  if (-not $map.ContainsKey($k)) { " +
        "    $map[$k] = @{ mountPoint = $k; volumeId = $k; volumeType = ''; encryptionMethod = ''; protectionStatus = ''; volumeStatus = ''; protectors = @{} }; " +
        "  } " +
        "  return $map[$k]; " +
        "} " +
        "function Add-Prot($volObj, $pidVal, $pwdVal) { " +
        "  if (-not $volObj -or -not $pwdVal) { return }; " +
        "  $pw = ([string]$pwdVal).Trim(); " +
        "  if (-not $pw) { return }; " +
        "  $id = ([string]$pidVal).Trim(); " +
        "  $key = if ($id) { $id.ToUpper() } else { 'PW:' + $pw }; " +
        "  $volObj.protectors[$key] = [PSCustomObject]@{ id = $id; recoveryPassword = $pw }; " +
        "} " +
        "$vols = Get-BitLockerVolume; " +
        "if ($vols) { " +
        "  foreach ($v in $vols) { " +
        "    $obj = Ensure-Vol $v.MountPoint; " +
        "    if (-not $obj) { continue }; " +
        "    $obj.volumeType = [string]$v.VolumeType; " +
        "    $obj.volumeId = ([string]$v.VolumeType) + ':' + $obj.mountPoint; " +
        "    $obj.encryptionMethod = [string]$v.EncryptionMethod; " +
        "    $obj.protectionStatus = [string]$v.ProtectionStatus; " +
        "    $obj.volumeStatus = [string]$v.VolumeStatus; " +
        "    if ($v.KeyProtector) { " +
        "      foreach ($p in $v.KeyProtector) { " +
        "        if ($p.KeyProtectorType -eq 'RecoveryPassword' -and $p.RecoveryPassword) { " +
        "          Add-Prot $obj $p.KeyProtectorId $p.RecoveryPassword; " +
        "        } " +
        "      } " +
        "    } " +
        "  } " +
        "} " +
        "$wmiVols = Get-CimInstance -Namespace 'root\\cimv2\\Security\\MicrosoftVolumeEncryption' -ClassName 'Win32_EncryptableVolume'; " +
        "if ($wmiVols) { " +
        "  foreach ($wv in $wmiVols) { " +
        "    $obj = Ensure-Vol $wv.DriveLetter; " +
        "    if (-not $obj) { continue }; " +
        "    if (-not $obj.protectionStatus) { " +
        "      if ($wv.ProtectionStatus -eq 1) { $obj.protectionStatus = 'On' } " +
        "      elseif ($wv.ProtectionStatus -eq 2) { $obj.protectionStatus = 'Unknown' } " +
        "      else { $obj.protectionStatus = 'Off' } " +
        "    } " +
        "    $resProt = Invoke-CimMethod -InputObject $wv -MethodName 'GetKeyProtectors' -Arguments @{ KeyProtectorType = [uint32]3 }; " +
        "    if ($resProt -and $resProt.VolumeKeyProtectorID) { " +
        "      foreach ($kid in $resProt.VolumeKeyProtectorID) { " +
        "        $resPwd = Invoke-CimMethod -InputObject $wv -MethodName 'GetKeyProtectorNumericalPassword' -Arguments @{ VolumeKeyProtectorID = [string]$kid }; " +
        "        if ($resPwd -and $resPwd.NumericalPassword) { " +
        "          Add-Prot $obj $kid $resPwd.NumericalPassword; " +
        "        } " +
        "      } " +
        "    } " +
        "  } " +
        "} " +
        "$drives = Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Name -match '^[A-Za-z]$' } | Select-Object -ExpandProperty Name; " +
        "foreach ($d in $drives) { " +
        "  $mp = ($d.ToUpper() + ':'); " +
        "  $obj = Ensure-Vol $mp; " +
        "  if ($obj -and $obj.protectors.Count -eq 0) { " +
        "    $mbOut = manage-bde -protectors -get $mp 2>$null; " +
        "    if ($mbOut) { " +
        "      $curId = ''; " +
        "      foreach ($line in $mbOut) { " +
        "        if ($line -match '(\\{[0-9A-Fa-f\\-]+\\})') { $curId = $matches[1]; } " +
        "        if ($line -match '([0-9]{6}(?:-[0-9]{6}){7})') { " +
        "          Add-Prot $obj $curId $matches[1]; " +
        "          $curId = ''; " +
        "        } " +
        "      } " +
        "    } " +
        "  } " +
        "} " +
        "foreach ($k in @($map.Keys)) { " +
        "  $item = $map[$k]; " +
        "  $vs = [string]$item.volumeStatus; " +
        "  if ($item.protectors.Count -eq 0 -and $vs -match '(?i)encrypt' -and $vs -notmatch '(?i)decrypt' -and $item.mountPoint -match '^[A-Z]:$') { " +
        "    $mbAdd = manage-bde -protectors -add $item.mountPoint -RecoveryPassword 2>$null; " +
        "    if ($mbAdd) { " +
        "      $curId = ''; " +
        "      foreach ($line in $mbAdd) { " +
        "        if ($line -match '(\\{[0-9A-Fa-f\\-]+\\})') { $curId = $matches[1]; } " +
        "        if ($line -match '([0-9]{6}(?:-[0-9]{6}){7})') { " +
        "          Add-Prot $item $curId $matches[1]; " +
        "          $curId = ''; " +
        "        } " +
        "      } " +
        "    } " +
        "    if ($item.protectors.Count -eq 0) { " +
        "      $mbGet = manage-bde -protectors -get $item.mountPoint 2>$null; " +
        "      if ($mbGet) { " +
        "        $curId = ''; " +
        "        foreach ($line in $mbGet) { " +
        "          if ($line -match '(\\{[0-9A-Fa-f\\-]+\\})') { $curId = $matches[1]; } " +
        "          if ($line -match '([0-9]{6}(?:-[0-9]{6}){7})') { " +
        "            Add-Prot $item $curId $matches[1]; " +
        "            $curId = ''; " +
        "          } " +
        "        } " +
        "      } " +
        "    } " +
        "  } " +
        "} " +
        "$results = @(); " +
        "foreach ($k in $map.Keys) { " +
        "  $item = $map[$k]; " +
        "  $protArr = @(); " +
        "  foreach ($pk in $item.protectors.Keys) { $protArr += $item.protectors[$pk]; } " +
        "  $results += [PSCustomObject]@{ " +
        "    mountPoint = $item.mountPoint; " +
        "    volumeId = $item.volumeId; " +
        "    volumeType = $item.volumeType; " +
        "    encryptionMethod = $item.encryptionMethod; " +
        "    protectionStatus = $item.protectionStatus; " +
        "    volumeStatus = $item.volumeStatus; " +
        "    protectors = $protArr " +
        "  }; " +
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

function createRecoveryKey(mountPoint) {
    if (!isWindows()) return;
    var mp = String(mountPoint || '').trim().toUpperCase().replace(/\\+$/, '');
    if (!/^[A-Z]:$/.test(mp)) {
        sendDebug('Unidad invalida para generar clave de recuperacion: ' + mp);
        return;
    }

    var psCreate =
        "$ErrorActionPreference = 'Stop'; " +
        "try { " +
        "  Add-BitLockerKeyProtector -MountPoint '" + mp + "' -RecoveryPasswordProtector | Out-Null; " +
        "  Write-Output 'OK:Add-BitLockerKeyProtector'; " +
        "} catch { " +
        "  $out = manage-bde -protectors -add '" + mp + "' -RecoveryPassword 2>&1; " +
        "  if ($LASTEXITCODE -eq 0) { Write-Output 'OK:manage-bde'; } " +
        "  else { Write-Output ('ERR:' + ($out -join ' ')); } " +
        "}";

    runPowerShell(psCreate, function (err, stdout, stderr) {
        var msg = ((stdout || '') + ' ' + (stderr || '')).trim();
        sendDebug('Generacion de clave en ' + mp + ': ' + (msg || (err ? err.message : 'completado')));
        setTimeout(collectAndSendKeys, 1500);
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
    if (cmd === 'createRecoveryKey' && args && args.mountPoint) {
        createRecoveryKey(args.mountPoint);
        return 'Creacion de clave de recuperacion iniciada.';
    }
    return '';
};

obj.serveraction = function (command, myparent, grandparent) {
    if (!command || command.plugin !== 'rescbitlocker') return;
    if (command.pluginaction === 'collectKeys' || command.pluginaction === 'scan') {
        collectAndSendKeys();
    } else if (command.pluginaction === 'createRecoveryKey' && command.mountPoint) {
        createRecoveryKey(command.mountPoint);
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
