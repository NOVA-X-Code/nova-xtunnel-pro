const express = require('express');
const db = require('../db/database');
const quota = require('../lib/quota');
const clientsLib = require('../lib/clients');
const audit = require('../lib/audit');
const connectionInfo = require('../lib/connectionInfo');
const config = require('../config');
const { requireReseller } = require('../middleware/auth');

const router = express.Router();
router.use(requireReseller);

function loadSelf(req) {
  return db.prepare('SELECT * FROM resellers WHERE id = ?').get(req.session.userId);
}

function actorFrom(req) {
  return { type: 'reseller', name: req.session.username };
}

router.get('/', (req, res) => {
  const reseller = loadSelf(req);
  if (!reseller) return res.redirect('/login');

  // If reseller is strictly a Code Reseller (cannot manage server accounts), redirect directly to access-codes!
  if (reseller.can_create_clients === 0 && reseller.can_create_codes !== 0) {
    return res.redirect('/reseller/access-codes');
  }

  const stats = quota.getResellerStats(reseller);
  const clients = stats.clients.map((c) => ({
    ...c,
    usageGb: clientsLib.clientUsageGb(c),
    connectionInfo: connectionInfo.buildConnectionInfo(c),
    password: clientsLib.getClientPassword(c),
    onlineCount: c._online
  }));
  const deletedClients = clientsLib.getDeletedClients(reseller.id);
  const activity = audit.recentByActor(reseller.id, 'reseller', 10);
  const allowedProtocols = config.PROTOCOLS.filter((p) => JSON.parse(reseller.protocols || '[]').includes(p.key));

  res.render('reseller/dashboard', {
    reseller, stats, clients, deletedClients, activity, allowedProtocols,
    error: req.query.error, success: req.query.success
  });
});

router.get('/activity', (req, res) => {
  const reseller = loadSelf(req);
  if (!reseller) return res.redirect('/login');
  const activity = audit.recentByActor(reseller.id, 'reseller', 300);
  res.render('activity', { activity, backUrl: '/reseller' });
});

router.post('/clients', (req, res) => {
  const reseller = loadSelf(req);
  if (!reseller) return res.redirect('/login');

  if (reseller.can_create_clients === 0) {
    return res.redirect('/reseller?error=' + encodeURIComponent('Accès refusé : La création de comptes serveur individuels n\'est pas autorisée pour votre profil.'));
  }
  try {
    const result = clientsLib.createClient(reseller.id, req.body, actorFrom(req));
    let msg = 'Compte client créé.';
    if (result.password) msg += ` Identifiants — ${req.body.type === 'ssh' ? 'utilisateur' : 'mot de passe'}: ${result.identifier}${req.body.type === 'ssh' ? ' / mdp: ' + result.password : ''}`;
    res.redirect('/reseller?success=' + encodeURIComponent(msg));
  } catch (e) {
    res.redirect('/reseller?error=' + encodeURIComponent(e.message));
  }
});

router.post('/clients/:clientId/edit', (req, res) => {
  const reseller = loadSelf(req);
  const client = db.prepare('SELECT * FROM clients WHERE id = ? AND reseller_id = ?').get(req.params.clientId, reseller.id);
  if (!client) return res.redirect('/reseller?error=Client introuvable');
  try {
    clientsLib.editClient(client.id, req.body, actorFrom(req));
    res.redirect('/reseller?success=' + encodeURIComponent('Client mis à jour.'));
  } catch (e) {
    res.redirect('/reseller?error=' + encodeURIComponent(e.message));
  }
});

router.post('/clients/:clientId/delete', (req, res) => {
  const reseller = loadSelf(req);
  const client = db.prepare('SELECT * FROM clients WHERE id = ? AND reseller_id = ?').get(req.params.clientId, reseller.id);
  if (!client) return res.redirect('/reseller?error=Client introuvable');
  try {
    clientsLib.deleteClient(client.id, actorFrom(req));
    res.redirect('/reseller?success=' + encodeURIComponent('Client supprimé.'));
  } catch (e) {
    res.redirect('/reseller?error=' + encodeURIComponent(e.message));
  }
});

router.post('/clients/:clientId/reset-usage', (req, res) => {
  const reseller = loadSelf(req);
  const client = db.prepare('SELECT * FROM clients WHERE id = ? AND reseller_id = ?').get(req.params.clientId, reseller.id);
  if (!client) return res.redirect('/reseller?error=Client introuvable');
  try {
    clientsLib.resetClientUsage(client.id, actorFrom(req));
    res.redirect('/reseller?success=' + encodeURIComponent('Consommation du client réinitialisée.'));
  } catch (e) {
    res.redirect('/reseller?error=' + encodeURIComponent(e.message));
  }
});

router.post('/clients/:clientId/toggle-lock', (req, res) => {
  const reseller = loadSelf(req);
  const client = db.prepare('SELECT * FROM clients WHERE id = ? AND reseller_id = ?').get(req.params.clientId, reseller.id);
  if (!client) return res.redirect('/reseller?error=Client introuvable');
  try {
    if (client.status === 'locked_manual') clientsLib.unlockClient(client.id, actorFrom(req));
    else clientsLib.lockClient(client.id, actorFrom(req));
    res.redirect('/reseller?success=' + encodeURIComponent('Statut mis à jour.'));
  } catch (e) {
    res.redirect('/reseller?error=' + encodeURIComponent(e.message));
  }
});

router.post('/clients/:clientId/password', (req, res) => {
  const reseller = loadSelf(req);
  const client = db.prepare('SELECT * FROM clients WHERE id = ? AND reseller_id = ?').get(req.params.clientId, reseller.id);
  if (!client) return res.redirect('/reseller?error=Client introuvable');
  try {
    const newPass = clientsLib.changeClientPassword(client.id, req.body.new_password, actorFrom(req));
    res.redirect('/reseller?success=' + encodeURIComponent('Mot de passe mis à jour : ' + newPass));
  } catch (e) {
    res.redirect('/reseller?error=' + encodeURIComponent(e.message));
  }
});

router.post('/change-password', (req, res) => {
  const reseller = loadSelf(req);
  try {
    const { new_password } = req.body;
    if (!new_password || new_password.length < 6) throw new Error('Le mot de passe doit contenir au moins 6 caractères.');
    const bcrypt = require('bcryptjs');
    const hash = bcrypt.hashSync(new_password, 10);
    db.prepare('UPDATE resellers SET password_hash = ? WHERE id = ?').run(hash, reseller.id);
    audit.log('reseller', req.session.username, 'reseller_change_password', 'Mot de passe changé', reseller.id);
    res.redirect('/reseller?success=' + encodeURIComponent('Mot de passe mis à jour.'));
  } catch (e) {
    res.redirect('/reseller?error=' + encodeURIComponent(e.message));
  }
});

// Access Codes Management for Resellers
router.get('/access-codes', (req, res) => {
  const reseller = loadSelf(req);
  if (!reseller) return res.redirect('/login');

  if (reseller.can_create_codes === 0) {
    return res.redirect('/reseller?error=' + encodeURIComponent('Accès refusé : La génération de codes Premium n\'est pas autorisée pour votre compte.'));
  }

  const accessCodes = db.prepare('SELECT * FROM access_codes WHERE reseller_id = ? ORDER BY id DESC').all(reseller.id);

  // Attach credentials so edit modal & info modal can display server details & per-server data
  accessCodes.forEach(ac => {
    ac.credentials = db.prepare(`
      SELECT cc.*, ct.name, ct.protocol, ct.server_ip, ct.server_port, ct.max_data_gb as template_default_max_gb
      FROM code_credentials cc
      JOIN config_templates ct ON cc.config_template_id = ct.id
      WHERE cc.access_code_id = ?
    `).all(ac.id);
  });
  const extraTemplates = db.prepare('SELECT * FROM config_templates WHERE is_base_config = 0 AND is_admin_only = 0').all();

  res.render('reseller/access_codes', {
    reseller,
    accessCodes,
    extraTemplates,
    error: req.query.error,
    success: req.query.success
  });
});

router.get('/access-codes/data', (req, res) => {
  const reseller = loadSelf(req);
  if (!reseller) return res.json({ error: 'unauthorized' });

  const accessCodes = db.prepare('SELECT * FROM access_codes WHERE reseller_id = ? ORDER BY id DESC').all(reseller.id);

  let resellerConsumedGb = reseller.consumed_quota_gb || 0;
  let expiredCount = 0;
  let depletedCount = 0;

  accessCodes.forEach(ac => {
    resellerConsumedGb += (ac.consumed_data_gb || 0);
    if (ac.status === 'expired') expiredCount++;
    if (ac.status === 'depleted') depletedCount++;
    ac.credentials = db.prepare(`
      SELECT cc.*, ct.name, ct.protocol, ct.server_ip, ct.server_port, ct.max_data_gb as template_default_max_gb
      FROM code_credentials cc
      JOIN config_templates ct ON cc.config_template_id = ct.id
      WHERE cc.access_code_id = ?
    `).all(ac.id);
  });

  const onlineCount = accessCodes.filter(c => c.last_seen_at && (Date.now() - c.last_seen_at) < 35000).length;
  const remainingCodes = reseller.max_users > 0 ? Math.max(0, reseller.max_users - accessCodes.length) : -1;

  res.json({
    accessCodes,
    onlineCount,
    totalCodesCount: accessCodes.length,
    expiredCount,
    depletedCount,
    resellerConsumedGb,
    resellerQuotaGb: reseller.data_quota_gb,
    maxUsers: reseller.max_users,
    remainingCodes
  });
});

router.post('/access-codes', (req, res) => {
  const reseller = loadSelf(req);
  if (!reseller) return res.redirect('/login');

  if (reseller.can_create_codes === 0) {
    return res.redirect('/reseller?error=' + encodeURIComponent('Accès refusé : La génération de codes Premium n\'est pas autorisée pour votre compte.'));
  }

  const currentCodesCount = db.prepare('SELECT COUNT(*) AS c FROM access_codes WHERE reseller_id = ?').get(reseller.id).c;
  if (reseller.max_users > 0 && currentCodesCount >= reseller.max_users) {
    return res.redirect('/reseller/access-codes?error=' + encodeURIComponent(`Accès refusé : Limite maximale de ${reseller.max_users} clés autorisées par l'administrateur atteinte. Supprimez un ancien code pour en créer un nouveau.`));
  }

  if (reseller.data_quota_gb !== null && reseller.data_quota_gb <= 0) {
    return res.redirect('/reseller/access-codes?error=' + encodeURIComponent('Accès refusé : Votre solde de Data Revendeur alloué par l\'administrateur est épuisé (0 Go restant). Contactez l\'administrateur pour recharger votre quota.'));
  }

  try {
    const accessCodesLib = require('../lib/accessCodes');
    const { clientReference, maxDataGb, expiryDays, hwid, selectedTemplateIds } = req.body;

    const templatesList = Array.isArray(selectedTemplateIds) ? selectedTemplateIds : (selectedTemplateIds ? [selectedTemplateIds] : []);

    const templateMaxDataGbs = {};
    if (req.body) {
      Object.keys(req.body).forEach(k => {
        if (k.startsWith('template_max_gb_')) {
          const tId = k.replace('template_max_gb_', '');
          templateMaxDataGbs[tId] = parseFloat(req.body[k]) || 0;
        }
      });
    }

    const result = accessCodesLib.createAccessCode({
      resellerId: reseller.id,
      clientReference: clientReference || '',
      maxDataGb: parseFloat(maxDataGb) || 10,
      expiryDays: req.body.expiryDays ? parseInt(req.body.expiryDays, 10) : null,
      expiryDate: req.body.expiryDate ? req.body.expiryDate.trim() : null,
      selectedTemplateIds: templatesList,
      templateMaxDataGbs
    });

    if (hwid && hwid.trim().length > 0) {
      db.prepare('UPDATE access_codes SET allowed_hwids = ? WHERE id = ?').run(hwid.trim().toUpperCase(), result.accessCodeId);
    }

    audit.log('reseller', req.session.username, 'create_access_code', `Code Premium généré: ${result.code}`, reseller.id);
    res.redirect('/reseller/access-codes?success=' + encodeURIComponent(`Code d'accès créé : ${result.code}`));
  } catch (e) {
    res.redirect('/reseller/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/access-codes/:id/edit', (req, res) => {
  const reseller = loadSelf(req);
  if (!reseller) return res.redirect('/login');

  try {
    const { clientReference, maxDataGb, expiryDays, expiryDate, hwid, status, selectedTemplateIds } = req.body;
    const codeId = req.params.id;

    const codeRow = db.prepare('SELECT * FROM access_codes WHERE id = ? AND reseller_id = ?').get(codeId, reseller.id);
    if (!codeRow) throw new Error("Code d'accès introuvable.");

    let expiryDateStr = (expiryDate && expiryDate.trim().length > 0) ? expiryDate.trim() : null;
    const validDays = parseInt(expiryDays, 10);
    if (!expiryDateStr && !isNaN(validDays) && validDays > 0) {
      const d = new Date();
      d.setDate(d.getDate() + validDays);
      expiryDateStr = d.toISOString().split('T')[0];
    }

    const todayStr = new Date().toISOString().slice(0, 10);
    let newStatus = status || codeRow.status;
    if ((codeRow.status === 'expired' || codeRow.status === 'depleted' || codeRow.status === 'locked') && (!expiryDateStr || expiryDateStr >= todayStr)) {
      if (!status || status === codeRow.status) {
        newStatus = 'active';
      }
    }

    db.prepare(`
      UPDATE access_codes SET
        client_reference = ?,
        max_data_gb = ?,
        expiry_days = ?,
        expiry_date = ?,
        allowed_hwids = ?,
        status = ?
      WHERE id = ? AND reseller_id = ?
    `).run(
      clientReference || '',
      parseFloat(maxDataGb) || 0,
      validDays || 30,
      expiryDateStr,
      hwid ? hwid.trim().toUpperCase() : '',
      newStatus,
      codeId,
      reseller.id
    );

    const templatesList = Array.isArray(selectedTemplateIds) ? selectedTemplateIds : (selectedTemplateIds ? [selectedTemplateIds] : []);
    const templateMaxDataGbs = {};
    if (req.body) {
      Object.keys(req.body).forEach(k => {
        if (k.startsWith('template_max_gb_')) {
          const tId = k.replace('template_max_gb_', '');
          templateMaxDataGbs[tId] = parseFloat(req.body[k]) || 0;
        }
      });
    }

    const accessCodesLib = require('../lib/accessCodes');
    accessCodesLib.updateAccessCodeTemplates(codeId, templatesList, templateMaxDataGbs);

    audit.log('reseller', req.session.username, 'edit_access_code', `Code Premium modifié : ${codeRow.code}`, reseller.id);
    res.redirect('/reseller/access-codes?success=' + encodeURIComponent(`Code d'accès ${codeRow.code} mis à jour.`));
  } catch (e) {
    res.redirect('/reseller/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/access-codes/:id/reset-usage', (req, res) => {
  const reseller = loadSelf(req);
  if (!reseller) return res.redirect('/login');

  try {
    const codeId = req.params.id;
    const codeRow = db.prepare('SELECT * FROM access_codes WHERE id = ? AND reseller_id = ?').get(codeId, reseller.id);
    if (!codeRow) throw new Error("Code d'accès introuvable.");

    db.prepare("UPDATE access_codes SET consumed_data_gb = 0, status = 'active' WHERE id = ?").run(codeId);
    db.prepare("UPDATE code_credentials SET consumed_data_gb = 0 WHERE access_code_id = ?").run(codeId);
    audit.log('reseller', req.session.username, 'reset_code_usage', `Consommation globale remise à 0 Go pour la clé #${codeId}`, reseller.id);
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'success' });
    }
    res.redirect('/reseller/access-codes?success=' + encodeURIComponent('Consommation de la clé d\'accès réinitialisée à 0 Go (Statut Réactivé).'));
  } catch (e) {
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'error', message: e.message });
    }
    res.redirect('/reseller/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/access-codes/:id/delete', (req, res) => {
  const reseller = loadSelf(req);
  if (!reseller) return res.redirect('/login');

  try {
    const codeRow = db.prepare('SELECT * FROM access_codes WHERE id = ? AND reseller_id = ?').get(req.params.id, reseller.id);
    if (codeRow && codeRow.consumed_data_gb > 0) {
      db.prepare('UPDATE resellers SET consumed_quota_gb = COALESCE(consumed_quota_gb, 0) + ? WHERE id = ?')
        .run(codeRow.consumed_data_gb, reseller.id);
    }
    db.prepare('DELETE FROM access_codes WHERE id = ? AND reseller_id = ?').run(req.params.id, reseller.id);
    audit.log('reseller', req.session.username, 'delete_access_code', `Code Premium ${codeRow ? codeRow.code : req.params.id} supprimé (historique de conso conservé)`, reseller.id);
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'success' });
    }
    res.redirect('/reseller/access-codes?success=' + encodeURIComponent('Code d\'accès supprimé.'));
  } catch (e) {
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'error', message: e.message });
    }
    res.redirect('/reseller/access-codes?error=' + encodeURIComponent(e.message));
  }
});

module.exports = router;
