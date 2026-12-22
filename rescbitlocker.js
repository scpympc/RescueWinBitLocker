/**
 * @description MeshCentral Plugin: Rescue Win BitLocker
 * @author scpympc
 * @version 1.0
 */
'use strict';

module.exports.rescbitlocker = function (parent) {
    var fs = require('fs');
    var path = require('path');

    var obj = {};
    obj.parent = parent;
    obj.meshServer = parent.parent;
    obj.VIEWS = path.join(__dirname, 'views') + path.sep;
    obj.exports = [
        'onDeviceRefreshEnd',
        'goPageStart'
    ];

    var dataDir = (obj.meshServer && obj.meshServer.datapath) ? obj.meshServer.datapath : __dirname;
    var dbFile = path.join(dataDir, 'rescbitlocker_keys.json');
    var keyStore = {};
    var nodeDiag = {};
    var autoCreateAttempts = {};
    var AUTO_CREATE_COOLDOWN_MS = 10 * 60 * 1000; // 10 minutos por equipo+unidad
    var PLUGIN_VERSION = '1.2.4';

    function logInfo(msg) {
        try {
            console.log('[rescbitlocker] ' + msg);
            if (obj.meshServer && typeof obj.meshServer.debug === 'function') {
                obj.meshServer.debug('rescbitlocker', msg);
            }
        } catch (ex) { }
    }

    function loadStore() {
        try {
            if (fs.existsSync(dbFile)) {
                var raw = fs.readFileSync(dbFile, 'utf8');
                var parsed = JSON.parse(raw);
                if (parsed && typeof parsed === 'object') {
                    keyStore = parsed;
                }
            }
        } catch (ex) {
            logInfo('Error cargando almacen de claves: ' + ex.message);
            keyStore = {};
        }
    }

    function saveStore() {
        try {
            var tmpFile = dbFile + '.tmp';
            fs.writeFileSync(tmpFile, JSON.stringify(keyStore, null, 2), 'utf8');
            fs.renameSync(tmpFile, dbFile);
        } catch (ex) {
            logInfo('Error guardando almacen de claves: ' + ex.message);
        }
    }

    function getOnlineAgent(nodeId) {
        try {
            if (obj.meshServer && obj.meshServer.webserver && obj.meshServer.webserver.wsagents) {
                return obj.meshServer.webserver.wsagents[nodeId] || null;
            }
        } catch (ex) { }
        return null;
    }

    function getNodeDisplayName(nodeId) {
        try {
            var agent = getOnlineAgent(nodeId);
            if (agent && agent.dbNodeName) return agent.dbNodeName;
            if (keyStore[nodeId] && keyStore[nodeId].hostname) return keyStore[nodeId].hostname;
        } catch (ex) { }
        return nodeId;
    }

    function isSiteAdmin(user) {
        if (!user) return false;
        if (typeof user.siteadmin === 'number') {
            return (user.siteadmin !== 0);
        }
        return Boolean(user.siteadmin);
    }

    function requestAgentScan(nodeId) {
        var agent = getOnlineAgent(nodeId);
        if (!agent) return false;
        try {
            agent.send(JSON.stringify({
                action: 'plugin',
                plugin: 'rescbitlocker',
                pluginaction: 'collectKeys'
            }));
            logInfo('Escaneo solicitado a ' + getNodeDisplayName(nodeId));
            return true;
        } catch (ex) {
            logInfo('Error enviando comando collectKeys a ' + nodeId + ': ' + ex.message);
            return false;
        }
    }

    function requestCreateRecoveryKey(nodeId, mountPoint) {
        var agent = getOnlineAgent(nodeId);
        var mp = sanitizeString(mountPoint, 8).toUpperCase().replace(/\\+$/, '');
        if (!agent || !/^[A-Z]:$/.test(mp)) return false;
        try {
            agent.send(JSON.stringify({
                action: 'plugin',
                plugin: 'rescbitlocker',
                pluginaction: 'createRecoveryKey',
                mountPoint: mp
            }));
            logInfo('Creacion de clave de recuperacion solicitada en ' + mp + ' para ' + getNodeDisplayName(nodeId));
            return true;
        } catch (ex) {
            logInfo('Error enviando createRecoveryKey a ' + nodeId + ': ' + ex.message);
            return false;
        }
    }

    function sanitizeString(value, maxLen) {
        if (value === null || value === undefined) return '';
        var str = String(value).trim();
        if (maxLen && str.length > maxLen) {
            str = str.slice(0, maxLen);
        }
        return str;
    }

    function mergeVolumesForNode(nodeId, payload, agentObj) {
        if (!nodeId || !payload) return { added: 0, updated: 0 };

        var nowIso = new Date().toISOString();
        var volumes = Array.isArray(payload.volumes) ? payload.volumes : [];
        var hostname = sanitizeString(payload.hostname, 255);
        var agent = agentObj || getOnlineAgent(nodeId);
        var nodeName = '';
        if (agent && agent.dbNodeName) {
            nodeName = sanitizeString(agent.dbNodeName, 255);
        } else if (agent && agent.name) {
            nodeName = sanitizeString(agent.name, 255);
        } else {
            nodeName = hostname;
        }
        var domain = (agent && agent.domain && agent.domain.id) ? sanitizeString(agent.domain.id, 128) : '';

        if (!keyStore[nodeId]) {
            keyStore[nodeId] = {
                nodeId: nodeId,
                nodeName: nodeName || hostname || nodeId,
                hostname: hostname || nodeName || '',
                domain: domain,
                firstSeen: nowIso,
                lastSeen: nowIso,
                volumes: {}
            };
        }

        var record = keyStore[nodeId];
        record.lastSeen = nowIso;
        if (nodeName) record.nodeName = nodeName;
        if (hostname) record.hostname = hostname;
        if (domain) record.domain = domain;
        if (!record.volumes || typeof record.volumes !== 'object') {
            record.volumes = {};
        }

        // Marcar todos los volumenes conocidos como desconectados temporalmente
        var existingKeys = Object.keys(record.volumes);
        for (var i = 0; i < existingKeys.length; i++) {
            record.volumes[existingKeys[i]].connected = false;
        }

        var added = 0;
        var updated = 0;

        for (var v = 0; v < volumes.length; v++) {
            var vol = volumes[v];
            if (!vol || typeof vol !== 'object') continue;

            var mountPoint = sanitizeString(vol.mountPoint || vol.MountPoint, 64);
            var volumeId = sanitizeString(vol.volumeId || vol.VolumeId, 128);
            var volKey = volumeId || mountPoint;
            if (!volKey) continue;

            var protectors = Array.isArray(vol.protectors) ? vol.protectors : [];
            if (!record.volumes[volKey]) {
                record.volumes[volKey] = {
                    volumeKey: volKey,
                    mountPoint: mountPoint,
                    volumeId: volumeId,
                    volumeType: sanitizeString(vol.volumeType || vol.VolumeType, 64),
                    encryptionMethod: sanitizeString(vol.encryptionMethod || vol.EncryptionMethod, 64),
                    protectionStatus: sanitizeString(vol.protectionStatus || vol.ProtectionStatus, 64),
                    volumeStatus: sanitizeString(vol.volumeStatus || vol.VolumeStatus, 64),
                    connected: true,
                    firstSeen: nowIso,
                    lastSeen: nowIso,
                    protectors: {}
                };
            }

            var targetVol = record.volumes[volKey];
            targetVol.mountPoint = mountPoint || targetVol.mountPoint;
            targetVol.volumeId = volumeId || targetVol.volumeId;
            targetVol.volumeType = sanitizeString(vol.volumeType || vol.VolumeType, 64) || targetVol.volumeType;
            targetVol.encryptionMethod = sanitizeString(vol.encryptionMethod || vol.EncryptionMethod, 64) || targetVol.encryptionMethod;
            targetVol.protectionStatus = sanitizeString(vol.protectionStatus || vol.ProtectionStatus, 64) || targetVol.protectionStatus;
            targetVol.volumeStatus = sanitizeString(vol.volumeStatus || vol.VolumeStatus, 64) || targetVol.volumeStatus;
            targetVol.connected = true;
            targetVol.lastSeen = nowIso;
            if (!targetVol.protectors || typeof targetVol.protectors !== 'object') {
                targetVol.protectors = {};
            }

            for (var p = 0; p < protectors.length; p++) {
                var prot = protectors[p];
                if (!prot || typeof prot !== 'object') continue;
                var protId = sanitizeString(prot.id || prot.KeyProtectorId, 128);
                var recoveryPassword = sanitizeString(prot.recoveryPassword || prot.RecoveryPassword, 128);
                if (!recoveryPassword) continue;
                if (!protId) protId = 'RP-' + recoveryPassword.slice(0, 8);

                if (!targetVol.protectors[protId]) {
                    targetVol.protectors[protId] = {
                        id: protId,
                        recoveryPassword: recoveryPassword,
                        firstSeen: nowIso,
                        lastSeen: nowIso
                    };
                    added++;
                } else {
                    targetVol.protectors[protId].recoveryPassword = recoveryPassword;
                    targetVol.protectors[protId].lastSeen = nowIso;
                    updated++;
                }
            }
        }

        saveStore();
        return { added: added, updated: updated };
    }

    function buildFlatEntries(filterNodeId) {
        var entries = [];
        var nodeIds = Object.keys(keyStore);
        for (var i = 0; i < nodeIds.length; i++) {
            var nId = nodeIds[i];
            if (filterNodeId && nId !== filterNodeId) continue;

            var rec = keyStore[nId];
            if (!rec) continue;
            var online = Boolean(getOnlineAgent(nId));
            var volumes = rec.volumes || {};
            var volKeys = Object.keys(volumes);

            for (var j = 0; j < volKeys.length; j++) {
                var vol = volumes[volKeys[j]];
                if (!vol) continue;
                var protectors = vol.protectors || {};
                var protIds = Object.keys(protectors);

                if (protIds.length === 0) {
                    // Omitir volumenes totalmente descifrados sin claves historicas
                    var vs = String(vol.volumeStatus || '').toLowerCase();
                    if (vs === 'fullydecrypted' || vs === 'decryptioninprogress') continue;
                    entries.push({
                        nodeId: nId,
                        nodeName: rec.nodeName || rec.hostname || nId,
                        hostname: rec.hostname || '',
                        domain: rec.domain || '',
                        online: online,
                        volumeKey: vol.volumeKey || volKeys[j],
                        mountPoint: vol.mountPoint || '-',
                        volumeId: vol.volumeId || '',
                        volumeType: vol.volumeType || '',
                        encryptionMethod: vol.encryptionMethod || '',
                        protectionStatus: vol.protectionStatus || '',
                        volumeStatus: vol.volumeStatus || '',
                        connected: Boolean(vol.connected),
                        protectorId: '',
                        recoveryPassword: '',
                        firstSeen: vol.firstSeen || rec.firstSeen || '',
                        lastSeen: vol.lastSeen || rec.lastSeen || ''
                    });
                } else {
                    for (var k = 0; k < protIds.length; k++) {
                        var prot = protectors[protIds[k]];
                        entries.push({
                            nodeId: nId,
                            nodeName: rec.nodeName || rec.hostname || nId,
                            hostname: rec.hostname || '',
                            domain: rec.domain || '',
                            online: online,
                            volumeKey: vol.volumeKey || volKeys[j],
                            mountPoint: vol.mountPoint || '-',
                            volumeId: vol.volumeId || '',
                            volumeType: vol.volumeType || '',
                            encryptionMethod: vol.encryptionMethod || '',
                            protectionStatus: vol.protectionStatus || '',
                            volumeStatus: vol.volumeStatus || '',
                            connected: Boolean(vol.connected),
                            protectorId: prot.id || protIds[k],
                            recoveryPassword: prot.recoveryPassword || '',
                            firstSeen: prot.firstSeen || vol.firstSeen || '',
                            lastSeen: prot.lastSeen || vol.lastSeen || ''
                        });
                    }
                }
            }
        }
        return entries;
    }

    function escapeCsv(val) {
        var str = (val === null || val === undefined) ? '' : String(val);
        if (str.indexOf('"') >= 0 || str.indexOf(',') >= 0 || str.indexOf('\n') >= 0 || str.indexOf('\r') >= 0) {
            return '"' + str.replace(/"/g, '""') + '"';
        }
        return str;
    }

    function deleteEntry(nodeId, volumeKey, protectorId) {
        if (!nodeId || !keyStore[nodeId]) return false;
        var rec = keyStore[nodeId];

        if (!volumeKey) {
            delete keyStore[nodeId];
            saveStore();
            return true;
        }

        if (!rec.volumes || !rec.volumes[volumeKey]) return false;

        if (!protectorId) {
            delete rec.volumes[volumeKey];
        } else {
            if (!rec.volumes[volumeKey].protectors || !rec.volumes[volumeKey].protectors[protectorId]) {
                return false;
            }
            delete rec.volumes[volumeKey].protectors[protectorId];
            if (Object.keys(rec.volumes[volumeKey].protectors).length === 0) {
                delete rec.volumes[volumeKey];
            }
        }

        if (Object.keys(rec.volumes).length === 0) {
            delete keyStore[nodeId];
        }

        saveStore();
        return true;
    }

    // Hook: se ejecuta al iniciar el servidor MeshCentral
    obj.server_startup = function () {
        loadStore();
        logInfo('Plugin Rescue Win BitLocker iniciado. Almacen: ' + dbFile);
    };

    // Hook: se ejecuta cuando un agente termina de conectarse y su core esta estable
    obj.hook_agentCoreIsStable = function (myparent, node) {
        try {
            var nodeId = (node && node.nodeid) ? node.nodeid : ((myparent && myparent.dbNodeKey) ? myparent.dbNodeKey : null);
            var osDesc = ((node && node.osdesc) ? node.osdesc : ((myparent && myparent.osdesc) ? myparent.osdesc : '')).toLowerCase();
            if (!nodeId) return;

            // Solo solicitar claves a equipos Windows
            if (osDesc && osDesc.indexOf('windows') === -1) return;

            setTimeout(function () {
                requestAgentScan(nodeId);
            }, 3000);
        } catch (ex) {
            logInfo('Error en hook_agentCoreIsStable: ' + ex.message);
        }
    };

    // Manejador de comandos enviados desde el agente (modules_meshcore) o desde la interfaz web
    obj.serveraction = function (command, myparent, grandparent) {
        try {
            if (!command || !command.pluginaction) return;

            // 1. Respuesta del agente con las claves de BitLocker
            if (command.pluginaction === 'saveKeys') {
                var agentNodeId = (myparent && myparent.dbNodeKey) ? myparent.dbNodeKey : null;
                if (!agentNodeId) return;
                var vols = Array.isArray(command.volumes) ? command.volumes : [];
                var stats = mergeVolumesForNode(agentNodeId, command, myparent);
                nodeDiag[agentNodeId] = {
                    lastResponse: new Date().toISOString(),
                    volumeCount: vols.length,
                    message: 'Ultima respuesta recibida (' + vols.length + ' volumenes).'
                };
                logInfo('Claves procesadas para ' + getNodeDisplayName(agentNodeId) + ' (nuevas: ' + stats.added + ', actualizadas: ' + stats.updated + ')');

                // Auto-generar clave de recuperacion solo si el volumen esta cifrado y no tiene protector RecoveryPassword
                var nowTs = Date.now();
                for (var vi = 0; vi < vols.length; vi++) {
                    var v = vols[vi];
                    if (!v || typeof v !== 'object') continue;
                    var vStatus = String(v.volumeStatus || v.VolumeStatus || '').toLowerCase();
                    var isEncrypted = (vStatus.indexOf('encrypt') >= 0 && vStatus.indexOf('decrypt') === -1);
                    if (!isEncrypted) continue;

                    var prots = Array.isArray(v.protectors) ? v.protectors : [];
                    var hasRecovery = false;
                    for (var pi = 0; pi < prots.length; pi++) {
                        if (prots[pi] && (prots[pi].recoveryPassword || prots[pi].RecoveryPassword)) {
                            hasRecovery = true;
                            break;
                        }
                    }
                    if (hasRecovery) continue;

                    var mp = sanitizeString(v.mountPoint || v.MountPoint, 8).toUpperCase().replace(/\\+$/, '');
                    if (!/^[A-Z]:$/.test(mp)) continue;

                    var attemptKey = agentNodeId + '|' + mp;
                    var lastAttempt = autoCreateAttempts[attemptKey] || 0;
                    if (nowTs - lastAttempt < AUTO_CREATE_COOLDOWN_MS) continue;

                    autoCreateAttempts[attemptKey] = nowTs;
                    logInfo('Volumen cifrado sin clave detectado (' + mp + ') en ' + getNodeDisplayName(agentNodeId) + '. Generando clave de recuperacion automaticamente...');
                    requestCreateRecoveryKey(agentNodeId, mp);
                }
                return;
            }

            if (command.pluginaction === 'debugLog') {
                var dbgNodeId = (myparent && myparent.dbNodeKey) ? myparent.dbNodeKey : null;
                if (dbgNodeId) {
                    nodeDiag[dbgNodeId] = {
                        lastResponse: new Date().toISOString(),
                        volumeCount: 0,
                        message: sanitizeString(command.message, 400)
                    };
                    logInfo('Diagnostico [' + getNodeDisplayName(dbgNodeId) + ']: ' + sanitizeString(command.message, 400));
                }
                return;
            }

            // 2. Comandos desde la sesion web del usuario (pestaña del dispositivo)
            var user = myparent && myparent.user ? myparent.user : null;
            if (!user) return;

            if (command.pluginaction === 'getKeys') {
                var reqNodeId = command.nodeid ? sanitizeString(command.nodeid, 255) : null;
                if (!reqNodeId && !isSiteAdmin(user)) {
                    myparent.ws.send(JSON.stringify({
                        action: 'plugin',
                        plugin: 'rescbitlocker',
                        pluginaction: 'keysData',
                        error: 'Permisos insuficientes.',
                        entries: []
                    }));
                    return;
                }
                myparent.ws.send(JSON.stringify({
                    action: 'plugin',
                    plugin: 'rescbitlocker',
                    pluginaction: 'keysData',
                    nodeid: reqNodeId,
                    entries: buildFlatEntries(reqNodeId)
                }));
                return;
            }

            if (command.pluginaction === 'requestScan') {
                var scanNodeId = command.nodeid ? sanitizeString(command.nodeid, 255) : null;
                var ok = scanNodeId ? requestAgentScan(scanNodeId) : false;
                myparent.ws.send(JSON.stringify({
                    action: 'plugin',
                    plugin: 'rescbitlocker',
                    pluginaction: 'scanStatus',
                    nodeid: scanNodeId,
                    ok: ok
                }));
                return;
            }

            if (command.pluginaction === 'deleteKey') {
                if (!isSiteAdmin(user)) return;
                var deleted = deleteEntry(
                    sanitizeString(command.nodeid, 255),
                    sanitizeString(command.volumekey, 128),
                    sanitizeString(command.protectorid, 128)
                );
                myparent.ws.send(JSON.stringify({
                    action: 'plugin',
                    plugin: 'rescbitlocker',
                    pluginaction: 'deleteStatus',
                    ok: deleted
                }));
                return;
            }
        } catch (ex) {
            logInfo('Error en serveraction: ' + ex.message);
        }
    };

    // Panel de administracion accesible desde "Mi Servidor -> Plugins"
    obj.handleAdminReq = function (req, res, user) {
        var action = req.query && req.query.action ? String(req.query.action) : '';
        if (!isSiteAdmin(user)) {
            logInfo('handleAdminReq DENEGADO (403) action=' + action + ' user=' + (user ? (user._id || user.name || 'desconocido') : 'null'));
            res.status(403).send('Acceso denegado. Se requieren permisos de administrador.');
            return;
        }

        if (action === 'list') {
            var nodeFilter = req.query.nodeid ? sanitizeString(req.query.nodeid, 255) : null;
            var entries = buildFlatEntries(nodeFilter);
            logInfo('handleAdminReq list nodeid=' + (nodeFilter || 'ALL') + ' entries=' + entries.length);
            res.setHeader('Content-Type', 'application/json; charset=utf-8');
            res.send(JSON.stringify({
                ok: true,
                entries: entries,
                totalNodes: Object.keys(keyStore).length,
                diag: nodeFilter ? (nodeDiag[nodeFilter] || null) : null
            }));
            return;
        }

        if (action === 'scan') {
            var targetNodeId = req.query.nodeid ? sanitizeString(req.query.nodeid, 255) : '';
            var scanOk = targetNodeId ? requestAgentScan(targetNodeId) : false;
            logInfo('handleAdminReq scan nodeid=' + (targetNodeId || '-') + ' ok=' + scanOk);
            res.setHeader('Content-Type', 'application/json; charset=utf-8');
            res.send(JSON.stringify({ ok: scanOk, nodeid: targetNodeId }));
            return;
        }

        if (action === 'createkey') {
            var keyNodeId = req.query.nodeid ? sanitizeString(req.query.nodeid, 255) : '';
            var keyMp = req.query.mountpoint ? sanitizeString(req.query.mountpoint, 8) : '';
            var createOk = (keyNodeId && keyMp) ? requestCreateRecoveryKey(keyNodeId, keyMp) : false;
            logInfo('handleAdminReq createkey nodeid=' + (keyNodeId || '-') + ' mp=' + (keyMp || '-') + ' ok=' + createOk);
            res.setHeader('Content-Type', 'application/json; charset=utf-8');
            res.send(JSON.stringify({ ok: createOk, nodeid: keyNodeId, mountpoint: keyMp }));
            return;
        }

        if (action === 'delete') {
            var delOk = deleteEntry(
                req.query.nodeid ? sanitizeString(req.query.nodeid, 255) : '',
                req.query.volumekey ? sanitizeString(req.query.volumekey, 128) : '',
                req.query.protectorid ? sanitizeString(req.query.protectorid, 128) : ''
            );
            res.setHeader('Content-Type', 'application/json; charset=utf-8');
            res.send(JSON.stringify({ ok: delOk }));
            return;
        }

        if (action === 'export') {
            var fmt = req.query.format === 'csv' ? 'csv' : 'json';
            var exportEntries = buildFlatEntries(null);
            if (fmt === 'csv') {
                var headers = ['Equipo', 'Hostname', 'NodeID', 'Unidad', 'VolumeID', 'EstadoProteccion', 'MetodoCifrado', 'Conectado', 'IDProtector', 'ClaveRecuperacion', 'PrimeraVez', 'UltimaVez'];
                var lines = [headers.join(',')];
                for (var i = 0; i < exportEntries.length; i++) {
                    var e = exportEntries[i];
                    lines.push([
                        escapeCsv(e.nodeName),
                        escapeCsv(e.hostname),
                        escapeCsv(e.nodeId),
                        escapeCsv(e.mountPoint),
                        escapeCsv(e.volumeId),
                        escapeCsv(e.protectionStatus),
                        escapeCsv(e.encryptionMethod),
                        escapeCsv(e.connected ? 'Si' : 'No'),
                        escapeCsv(e.protectorId),
                        escapeCsv(e.recoveryPassword),
                        escapeCsv(e.firstSeen),
                        escapeCsv(e.lastSeen)
                    ].join(','));
                }
                res.setHeader('Content-Type', 'text/csv; charset=utf-8');
                res.setHeader('Content-Disposition', 'attachment; filename="bitlocker_keys.csv"');
                res.send(lines.join('\r\n'));
            } else {
                res.setHeader('Content-Type', 'application/json; charset=utf-8');
                res.setHeader('Content-Disposition', 'attachment; filename="bitlocker_keys.json"');
                res.send(JSON.stringify(exportEntries, null, 2));
            }
            return;
        }

        // Renderizar la vista principal del panel de plugins
        res.render(obj.VIEWS + 'admin', {
            pluginName: 'Rescue Win BitLocker',
            shortName: 'rescbitlocker'
        });
    };

    // --- Hooks de interfaz web (se exportan al navegador) ---
    obj.goPageStart = function (pageId, event) {
        // Sin cambios necesarios al navegar entre paginas globales
    };

    obj.onDeviceRefreshEnd = function () {
        var DBG = '[rescbitlocker v1.2.4]';
        function dbgLog(msg, extra) {
            try {
                if (typeof console !== 'undefined' && console.log) {
                    if (extra !== undefined) console.log(DBG, msg, extra);
                    else console.log(DBG, msg);
                }
            } catch (ex) { }
        }
        function dbgErr(msg, err) {
            try {
                if (typeof console !== 'undefined' && console.error) {
                    if (err !== undefined) console.error(DBG, msg, err);
                    else console.error(DBG, msg);
                }
            } catch (ex) { }
        }
        function setStatus(msg, isError) {
            var el = document.getElementById('rblDeviceStatus');
            if (el) {
                el.style.color = isError ? '#b91c1c' : '#666';
                el.textContent = msg;
            }
        }

        try {
            if (typeof currentNode === 'undefined' || !currentNode) {
                dbgLog('onDeviceRefreshEnd omitido: currentNode no disponible');
                return;
            }
            var osDesc = (currentNode.osdesc || '').toLowerCase();
            if (osDesc.indexOf('windows') === -1) {
                dbgLog('onDeviceRefreshEnd omitido: equipo no Windows', currentNode.osdesc);
                return;
            }
            if (typeof pluginHandler === 'undefined' || !pluginHandler.registerPluginTab) {
                dbgErr('pluginHandler.registerPluginTab no disponible');
                return;
            }

            pluginHandler.registerPluginTab({
                tabTitle: 'BitLocker',
                tabId: 'pluginRescBitLocker',
                show: true
            });

            var container = document.getElementById('pluginRescBitLocker');
            if (!container) {
                dbgErr('No se encontro el contenedor #pluginRescBitLocker tras registerPluginTab');
                return;
            }

            container.innerHTML =
                '<div style="padding:12px;font-family:Segoe UI,Arial,sans-serif;">' +
                '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px;flex-wrap:wrap;">' +
                '<h3 style="margin:0;">Claves de BitLocker <small style="font-weight:normal;color:#888;font-size:11px;">v1.2.4</small></h3>' +
                '<div style="display:flex;gap:8px;">' +
                '<button id="rblRefreshBtn" style="padding:6px 12px;cursor:pointer;">Actualizar</button>' +
                '<button id="rblScanBtn" style="padding:6px 12px;cursor:pointer;">Escanear ahora</button>' +
                '</div>' +
                '</div>' +
                '<div id="rblDeviceStatus" style="font-size:12px;color:#666;margin-bottom:8px;">Cargando claves guardadas... (v1.2.4)</div>' +
                '<div id="rblDeviceTable"></div>' +
                '</div>';

            var refreshBtn = document.getElementById('rblRefreshBtn');
            var scanBtn = document.getElementById('rblScanBtn');
            var tableEl = document.getElementById('rblDeviceTable');
            var targetNodeId = currentNode._id;
            var baseUrl = 'pluginadmin.ashx?pin=rescbitlocker';

            dbgLog('Inicializando pestana BitLocker para nodeId=' + targetNodeId + ', path=' + window.location.pathname);

            if (!targetNodeId) {
                dbgErr('currentNode._id esta vacio o indefinido', currentNode);
                setStatus('Error: no se pudo obtener el ID del equipo (currentNode._id vacio).', true);
                return;
            }

            if (typeof fetch !== 'function') {
                dbgErr('El navegador no soporta fetch()');
                setStatus('Error: fetch() no esta disponible en este navegador.', true);
                return;
            }

            function esc(str) {
                return String(str === null || str === undefined ? '' : str)
                    .replace(/&/g, '&amp;')
                    .replace(/</g, '&lt;')
                    .replace(/>/g, '&gt;')
                    .replace(/"/g, '&quot;')
                    .replace(/'/g, '&#39;');
            }

            function fetchJsonWithTimeout(url, label, timeoutMs) {
                var ms = timeoutMs || 10000;
                var settled = false;
                var controller = (typeof AbortController === 'function') ? new AbortController() : null;

                return new Promise(function (resolve, reject) {
                    var timer = setTimeout(function () {
                        if (settled) return;
                        settled = true;
                        if (controller) {
                            try { controller.abort(); } catch (ex) { }
                        }
                        reject(new Error('Tiempo de espera agotado (' + (ms / 1000) + 's) en ' + label + '. URL: ' + url));
                    }, ms);

                    var opts = { credentials: 'same-origin' };
                    if (controller) opts.signal = controller.signal;

                    dbgLog('Iniciando fetch (' + label + '): ' + url);
                    fetch(url, opts)
                        .then(function (res) {
                            dbgLog('Respuesta HTTP (' + label + '): status=' + res.status + ' ok=' + res.ok + ' content-type=' + (res.headers ? res.headers.get('content-type') : '?'));
                            if (res.status === 403) {
                                throw new Error('Acceso denegado (HTTP 403). Se requieren permisos de administrador.');
                            }
                            if (!res.ok) {
                                throw new Error('Error HTTP ' + res.status + ' en ' + label + '.');
                            }
                            return res.text();
                        })
                        .then(function (rawText) {
                            if (settled) return;
                            clearTimeout(timer);
                            settled = true;
                            try {
                                resolve(JSON.parse(rawText));
                            } catch (parseErr) {
                                dbgErr('Respuesta no JSON en ' + label + ':', rawText.slice(0, 300));
                                reject(new Error('La respuesta del servidor no es JSON valido (' + label + '): ' + rawText.slice(0, 120)));
                            }
                        })
                        .catch(function (err) {
                            if (settled) return;
                            clearTimeout(timer);
                            settled = true;
                            reject(err);
                        });
                });
            }

            function renderDeviceEntries(entries, diag) {
                var targetTable = document.getElementById('rblDeviceTable') || tableEl;
                if (!entries || entries.length === 0) {
                    if (diag && diag.message) {
                        setStatus('Sin claves registradas. Agente: ' + diag.message, false);
                    } else {
                        setStatus('No hay claves registradas y el servidor aun no ha recibido respuesta del agente. Reinicia MeshCentral y reconecta el equipo.', false);
                    }
                    if (targetTable) targetTable.innerHTML = '';
                    return;
                }
                setStatus(entries.length + ' registro(s) encontrado(s).', false);
                var html = '<table style="width:100%;border-collapse:collapse;font-size:13px;">' +
                    '<thead><tr style="background:#f0f2f5;text-align:left;">' +
                    '<th style="padding:8px;border:1px solid #ddd;">Unidad</th>' +
                    '<th style="padding:8px;border:1px solid #ddd;">Estado</th>' +
                    '<th style="padding:8px;border:1px solid #ddd;">ID de protector</th>' +
                    '<th style="padding:8px;border:1px solid #ddd;">Clave de recuperacion</th>' +
                    '<th style="padding:8px;border:1px solid #ddd;">Ultima vez</th>' +
                    '</tr></thead><tbody>';

                for (var i = 0; i < entries.length; i++) {
                    var e = entries[i];
                    var keyCell = '';
                    if (e.recoveryPassword) {
                        keyCell = esc(e.recoveryPassword);
                    } else {
                        var isEnc = String(e.volumeStatus || '').toLowerCase().indexOf('encrypt') >= 0;
                        keyCell = (isEnc ? '<strong>Cifrado sin clave de recuperacion</strong>' : 'Sin clave de recuperacion');
                        if (e.online && /^[A-Za-z]:$/.test(e.mountPoint || '')) {
                            keyCell += ' <button class="rblCreateKeyBtn" data-mp="' + esc(e.mountPoint) + '" style="margin-left:8px;padding:3px 8px;cursor:pointer;">Generar clave</button>';
                        }
                    }
                    html += '<tr>' +
                        '<td style="padding:8px;border:1px solid #ddd;">' + esc(e.mountPoint) + (e.connected ? '' : ' <small>(desconectado)</small>') + '</td>' +
                        '<td style="padding:8px;border:1px solid #ddd;">' + esc(e.protectionStatus || '-') + (e.volumeStatus ? ' <small>(' + esc(e.volumeStatus) + ')</small>' : '') + '</td>' +
                        '<td style="padding:8px;border:1px solid #ddd;font-family:monospace;">' + esc(e.protectorId || '-') + '</td>' +
                        '<td style="padding:8px;border:1px solid #ddd;font-family:monospace;">' + keyCell + '</td>' +
                        '<td style="padding:8px;border:1px solid #ddd;">' + esc(e.lastSeen ? new Date(e.lastSeen).toLocaleString() : '-') + '</td>' +
                        '</tr>';
                }
                html += '</tbody></table>';
                if (targetTable) targetTable.innerHTML = html;

                var createBtns = targetTable ? targetTable.querySelectorAll('.rblCreateKeyBtn') : [];
                for (var b = 0; b < createBtns.length; b++) {
                    createBtns[b].onclick = function () {
                        var mp = this.getAttribute('data-mp');
                        if (!confirm('¿Generar una nueva clave de recuperacion de BitLocker en ' + mp + '?')) return;
                        setStatus('Solicitando creacion de clave en ' + mp + '...', false);
                        var url = baseUrl + '&action=createkey&nodeid=' + encodeURIComponent(targetNodeId) + '&mountpoint=' + encodeURIComponent(mp);
                        fetchJsonWithTimeout(url, 'createkey', 10000)
                            .then(function (data) {
                                if (data && data.ok) {
                                    setStatus('Creacion de clave solicitada en ' + mp + '. Actualizando en unos segundos...', false);
                                    setTimeout(loadDeviceKeys, 6000);
                                } else {
                                    setStatus('No se pudo solicitar la creacion de la clave (equipo offline o unidad invalida).', true);
                                }
                            })
                            .catch(function (err) {
                                dbgErr('Error en createkey:', err);
                                setStatus('Error al solicitar la creacion de la clave: ' + (err && err.message ? err.message : String(err)), true);
                            });
                    };
                }
            }

            function loadDeviceKeys() {
                var url = baseUrl + '&action=list&nodeid=' + encodeURIComponent(targetNodeId);
                setStatus('Consultando claves en ' + url + ' ...', false);
                fetchJsonWithTimeout(url, 'list', 10000)
                    .then(function (data) {
                        dbgLog('Datos recibidos de list:', data);
                        renderDeviceEntries((data && Array.isArray(data.entries)) ? data.entries : [], data ? data.diag : null);
                    })
                    .catch(function (err) {
                        dbgErr('Error en loadDeviceKeys:', err);
                        setStatus('Error al cargar las claves: ' + (err && err.message ? err.message : String(err)), true);
                    });
            }

            if (refreshBtn) {
                refreshBtn.onclick = function () {
                    loadDeviceKeys();
                };
            }

            if (scanBtn) {
                scanBtn.onclick = function () {
                    setStatus('Solicitando escaneo al equipo...', false);
                    var url = baseUrl + '&action=scan&nodeid=' + encodeURIComponent(targetNodeId);
                    fetchJsonWithTimeout(url, 'scan', 10000)
                        .then(function (data) {
                            dbgLog('Respuesta de scan:', data);
                            if (data && data.ok) {
                                setStatus('Escaneo solicitado. Actualizando resultados en unos segundos...', false);
                                setTimeout(loadDeviceKeys, 5000);
                            } else {
                                setStatus('No se pudo contactar con el equipo (offline o agente no conectado).', true);
                            }
                        })
                        .catch(function (err) {
                            dbgErr('Error en scan:', err);
                            setStatus('Error al solicitar el escaneo: ' + (err && err.message ? err.message : String(err)), true);
                        });
                };
            }

            loadDeviceKeys();
        } catch (fatalEx) {
            dbgErr('Excepcion fatal en onDeviceRefreshEnd:', fatalEx);
            var errMsg = DBG + ' Error JS: ' + (fatalEx && fatalEx.message ? fatalEx.message : String(fatalEx));
            var errEl = document.getElementById('rblDeviceStatus') || document.getElementById('pluginRescBitLocker');
            if (errEl) {
                errEl.style.color = '#b91c1c';
                errEl.textContent = errMsg;
            }
        }
    };

    // Cargar datos si el plugin se recarga en caliente
    loadStore();

    return obj;
};
