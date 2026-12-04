const express = require('express');
const bcrypt = require('bcryptjs');
const db = require('../db/database');
const quota = require('../lib/quota');
const clientsLib = require('../lib/clients');
const audit = require('../lib/audit');
const connectionInfo = require('../lib/connectionInfo');
const config = require('../config');
const { requireAdmin } = require('../middleware/auth');

const router = express.Router();
router.use(requireAdmin);

function actorFrom(req) {
  return { type: 'admin', name: req.session.username };
}

router.get('/', (req, res) => {
  const resellers = db.prepare('SELECT * FROM resellers ORDER BY created_at DESC').all();
  const enriched = resellers.map((r) => ({ ...r, stats: quota.getResellerStats(r) }));
  const activity = audit.recent(null, 10);
  res.render('admin/dashboard', {
    resellers: enriched, protocols: config.PROTOCOLS, activity,
    error: req.query.error, success: req.query.success
  });
});

router.get('/activity', (req, res) => {
  const activity = audit.recent(null, 300);
  res.render('activity', { activity, backUrl: '/admin' });
});

router.post('/resellers', (req, res) => {
  try {
    const { username, password, max_users, data_quota_gb, expiry_date, notes } = req.body;
    const protocols = [].concat(req.body.protocols || []);
    const canCreateCodes = (req.body.can_create_codes === '1' || req.body.can_create_codes === 'on') ? 1 : 0;
    const canCreateClients = (req.body.can_create_clients === '1' || req.body.can_create_clients === 'on') ? 1 : 0;
    if (!username || !password) throw new Error('Nom d\'utilisateur et mot de passe requis.');

    const hash = bcrypt.hashSync(password, 10);
    const info = db.prepare(`
      INSERT INTO resellers (username, password_hash, data_quota_gb, max_users, protocols, expiry_date, notes, can_create_codes, can_create_clients)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      username,
      hash,
      data_quota_gb === '' ? null : parseFloat(data_quota_gb),
      parseInt(max_users, 10) || 10,
      JSON.stringify(protocols),
      expiry_date || null,
      notes || '',
      canCreateCodes,
      canCreateClients
    );

    audit.log('admin', req.session.username, 'reseller_create', `Création du reseller "${username}"`, info.lastInsertRowid);
    res.redirect('/admin?success=' + encodeURIComponent('Reseller créé avec succès.'));
  } catch (e) {
    res.redirect('/admin?error=' + encodeURIComponent(e.message));
  }
});

router.get('/resellers/:id', (req, res) => {
  const reseller = db.prepare('SELECT * FROM resellers WHERE id = ?').get(req.params.id);
  if (!reseller) return res.redirect('/admin?error=Reseller introuvable');
  const stats = quota.getResellerStats(reseller);
  const clientsWithUsage = stats.clients.map((c) => ({
    ...c,
    usageGb: clientsLib.clientUsageGb(c),
    connectionInfo: connectionInfo.buildConnectionInfo(c),
    password: clientsLib.getClientPassword(c),
    onlineCount: c._online
  }));
  const deletedClients = clientsLib.getDeletedClients(reseller.id);
  const activity = audit.recent(reseller.id, 10);

  const resellerAccessCodes = db.prepare('SELECT * FROM access_codes WHERE reseller_id = ? ORDER BY id DESC').all(reseller.id);
  resellerAccessCodes.forEach(ac => {
    ac.credentials = db.prepare(`
      SELECT cc.*, ct.name, ct.protocol, ct.server_ip, ct.server_port, ct.max_data_gb as template_default_max_gb
      FROM code_credentials cc
      JOIN config_templates ct ON cc.config_template_id = ct.id
      WHERE cc.access_code_id = ?
    `).all(ac.id);
  });
  const extraTemplates = db.prepare('SELECT * FROM config_templates WHERE is_base_config = 0 ORDER BY sort_order ASC, id DESC').all();

  res.render('admin/reseller_detail', {
    reseller, stats, clients: clientsWithUsage, resellerAccessCodes, extraTemplates, deletedClients, activity, protocols: config.PROTOCOLS,
    error: req.query.error, success: req.query.success
  });
});

router.post('/resellers/:id/edit', (req, res) => {
  const id = req.params.id;
  try {
    const { max_users, data_quota_gb, expiry_date, notes, new_password } = req.body;
    const protocols = [].concat(req.body.protocols || []);
    const canCreateCodes = (req.body.can_create_codes === '1' || req.body.can_create_codes === 'on') ? 1 : 0;
    const canCreateClients = (req.body.can_create_clients === '1' || req.body.can_create_clients === 'on') ? 1 : 0;

    db.prepare(`
      UPDATE resellers SET max_users = ?, data_quota_gb = ?, protocols = ?, expiry_date = ?, notes = ?, can_create_codes = ?, can_create_clients = ?
      WHERE id = ?
    `).run(
      parseInt(max_users, 10) || 10,
      data_quota_gb === '' ? null : parseFloat(data_quota_gb),
      JSON.stringify(protocols),
      expiry_date || null,
      notes || '',
      canCreateCodes,
      canCreateClients,
      id
    );

    if (new_password) {
      const hash = bcrypt.hashSync(new_password, 10);
      db.prepare('UPDATE resellers SET password_hash = ? WHERE id = ?').run(hash, id);
    }

    audit.log('admin', req.session.username, 'reseller_edit', 'Paramètres du reseller mis à jour' + (new_password ? ' (mot de passe changé)' : ''), id);
    res.redirect(`/admin/resellers/${id}?success=` + encodeURIComponent('Reseller mis à jour.'));
  } catch (e) {
    res.redirect(`/admin/resellers/${id}?error=` + encodeURIComponent(e.message));
  }
});

router.post('/resellers/:id/toggle-lock', (req, res) => {
  const reseller = db.prepare('SELECT * FROM resellers WHERE id = ?').get(req.params.id);
  const newStatus = reseller.status === 'active' ? 'locked_manual' : 'active';
  db.prepare('UPDATE resellers SET status = ? WHERE id = ?').run(newStatus, reseller.id);
  audit.log('admin', req.session.username, 'reseller_toggle_lock',
    `Reseller "${reseller.username}" ${newStatus === 'active' ? 'déverrouillé' : 'verrouillé'} manuellement`, reseller.id);

  const activeClients = db.prepare('SELECT * FROM clients WHERE reseller_id = ? AND deleted = 0').all(reseller.id);
  for (const c of activeClients) {
    try {
      if (newStatus === 'locked_manual') clientsLib.lockClient(c.id, actorFrom(req));
      else if (c.status !== 'locked_manual') clientsLib.unlockClient(c.id, actorFrom(req));
    } catch { /* keep going even if one account fails */ }
  }
  res.redirect(`/admin/resellers/${reseller.id}?success=` + encodeURIComponent('Statut du reseller mis à jour.'));
});

router.post('/resellers/:id/delete', (req, res) => {
  const id = req.params.id;
  try {
    const reseller = db.prepare('SELECT * FROM resellers WHERE id = ?').get(id);
    const activeClients = db.prepare('SELECT * FROM clients WHERE reseller_id = ? AND deleted = 0').all(id);
    for (const c of activeClients) {
      try { clientsLib.deleteClient(c.id, actorFrom(req)); } catch { /* continue cleanup */ }
    }
    db.prepare('DELETE FROM resellers WHERE id = ?').run(id);
    audit.log('admin', req.session.username, 'reseller_delete', `Suppression du reseller "${reseller ? reseller.username : id}" et de tous ses comptes`, null);
    res.redirect('/admin?success=' + encodeURIComponent('Reseller et ses comptes supprimés.'));
  } catch (e) {
    res.redirect('/admin?error=' + encodeURIComponent(e.message));
  }
});

router.get('/access-codes', (req, res) => {
  const templates = db.prepare('SELECT * FROM config_templates ORDER BY sort_order ASC, id DESC').all();
  const extraTemplates = db.prepare('SELECT * FROM config_templates WHERE is_base_config = 0 ORDER BY sort_order ASC, id DESC').all();
  const notifications = db.prepare('SELECT * FROM broadcast_notifications ORDER BY id DESC').all();

  const appSettingsRows = db.prepare('SELECT * FROM app_settings').all();
  const appSettings = {};
  appSettingsRows.forEach(s => appSettings[s.key] = s.value);

  res.render('admin/access_codes', {
    templates,
    extraTemplates,
    notifications,
    appSettings,
    domain: config.DOMAIN || req.hostname,
    error: req.query.error,
    success: req.query.success
  });
});

router.get('/premium-codes', (req, res) => {
  const accessCodes = db.prepare(`
    SELECT ac.*, r.username as reseller_username
    FROM access_codes ac
    LEFT JOIN resellers r ON ac.reseller_id = r.id
    WHERE ac.reseller_id IS NULL
    ORDER BY ac.id DESC
  `).all();

  // Attach credentials to each access code
  accessCodes.forEach(ac => {
    ac.credentials = db.prepare(`
      SELECT cc.*, ct.name, ct.protocol, ct.server_ip, ct.server_port, ct.max_data_gb as template_default_max_gb
      FROM code_credentials cc
      JOIN config_templates ct ON cc.config_template_id = ct.id
      WHERE cc.access_code_id = ?
    `).all(ac.id);
  });

  const extraTemplates = db.prepare('SELECT * FROM config_templates WHERE is_base_config = 0 ORDER BY sort_order ASC, id DESC').all();

  // Summary Metrics Admin
  const onlineCount = accessCodes.filter(c => c.last_seen_at && (Date.now() - c.last_seen_at) < 35000).length;
  const totalCodesCount = accessCodes.length;
  let totalConsumedGb = 0;
  let lockedCount = 0;
  let expiredCount = 0;
  let depletedCount = 0;

  accessCodes.forEach(c => {
    totalConsumedGb += (c.consumed_data_gb || 0);
    if (c.status === 'locked') lockedCount++;
    if (c.status === 'expired') expiredCount++;
    if (c.status === 'depleted') depletedCount++;
  });

  res.render('admin/premium_codes', {
    accessCodes,
    extraTemplates,
    onlineCount,
    totalCodesCount,
    totalConsumedGb,
    lockedCount,
    expiredCount,
    depletedCount,
    domain: config.DOMAIN || req.hostname,
    error: req.query.error,
    success: req.query.success
  });
});

router.get('/premium-codes/data', (req, res) => {
  const accessCodes = db.prepare(`
    SELECT ac.*, r.username as reseller_username
    FROM access_codes ac
    LEFT JOIN resellers r ON ac.reseller_id = r.id
    WHERE ac.reseller_id IS NULL
    ORDER BY ac.id DESC
  `).all();

  accessCodes.forEach(ac => {
    ac.credentials = db.prepare(`
      SELECT cc.*, ct.name, ct.protocol, ct.server_ip, ct.server_port, ct.max_data_gb as template_default_max_gb
      FROM code_credentials cc
      JOIN config_templates ct ON cc.config_template_id = ct.id
      WHERE cc.access_code_id = ?
    `).all(ac.id);
  });

  const onlineCount = accessCodes.filter(c => c.last_seen_at && (Date.now() - c.last_seen_at) < 35000).length;
  const totalCodesCount = accessCodes.length;
  let totalConsumedGb = 0;
  let lockedCount = 0;
  let expiredCount = 0;
  let depletedCount = 0;

  accessCodes.forEach(c => {
    totalConsumedGb += (c.consumed_data_gb || 0);
    if (c.status === 'locked') lockedCount++;
    if (c.status === 'expired') expiredCount++;
    if (c.status === 'depleted') depletedCount++;
  });

  res.json({
    accessCodes,
    onlineCount,
    totalCodesCount,
    totalConsumedGb,
    lockedCount,
    expiredCount,
    depletedCount
  });
});

router.post('/config-templates', (req, res) => {
  try {
    const { name, info, flag, protocol, server_ip, server_port, proxy_ip, proxy_port, payload, sni, v2ray_link, public_key, nameserver, dns_server, xray_inbound_id, path, default_user, default_pass, access_type, is_customizable, is_quota_counted, max_data_gb } = req.body;

    let is_base_config = 0;
    let is_global_premium = 0;

    if (access_type === 'base' || req.body.is_base_config === '1') {
      is_base_config = 1;
    } else if (access_type === 'global_premium' || req.body.is_global_premium === '1') {
      is_global_premium = 1;
    }

    const isCustomizableVal = (req.body.is_customizable === '1' || req.body.is_customizable === 'on') ? 1 : 0;
    const isAutoGenVal = (req.body.is_auto_generated === '1' || req.body.is_auto_generated === 'on') ? 1 : 0;
    const isAdminOnlyVal = (req.body.is_admin_only === '1' || req.body.is_admin_only === 'on') ? 1 : 0;
    const isActiveVal = (req.body.is_active === '1' || req.body.is_active === 'on') ? 1 : 0;

    const resultInfo = db.prepare(`
      INSERT INTO config_templates (
        name, info, flag, protocol, server_ip, server_port, proxy_ip, proxy_port, payload, sni, v2ray_link, public_key, nameserver, dns_server, xray_inbound_id, path, default_user, default_pass,
        is_base_config, is_customizable, is_quota_counted, is_global_premium, max_data_gb, is_auto_generated, is_admin_only, is_active
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      name,
      info || '',
      flag || 'fr',
      protocol,
      server_ip || '',
      parseInt(server_port, 10) || 443,
      proxy_ip || '',
      parseInt(proxy_port, 10) || 8080,
      payload || '',
      sni || '',
      v2ray_link || '',
      public_key || '',
      nameserver || '',
      dns_server || '8.8.8.8',
      xray_inbound_id ? parseInt(xray_inbound_id, 10) : null,
      path || '',
      default_user || null,
      default_pass || null,
      is_base_config,
      isCustomizableVal,
      is_quota_counted === '1' ? 1 : 0,
      is_global_premium,
      parseFloat(max_data_gb) || 0,
      isAutoGenVal,
      isAdminOnlyVal,
      isActiveVal
    );

    const insertedId = resultInfo.lastInsertRowid;
    if (is_base_config === 1 || is_global_premium === 1) {
      propagateTemplateToExistingCodes(insertedId, xray_inbound_id);
    }

    audit.log('admin', req.session.username, 'create_template', `Template créé : ${name}`, null);

    // Auto-provision default SSH user and ZiVPN password on system
    const targetUser = default_user || 'NOSTRA';
    const targetPass = default_pass || '@LaBoKingFreeSurf';
    try {
      const systemLib = require('../lib/system');
      const zivpnLib = require('../lib/zivpn');
      systemLib.createSshUser({
        username: targetUser,
        password: targetPass,
        expiryDate: null,
        maxConnections: 0,
        quotaGb: 0
      });
      zivpnLib.addPassword(targetPass, { expires: null, quota_gb: 0 });
    } catch (e) {}

    res.redirect('/admin/access-codes?success=' + encodeURIComponent('Template de config ajouté.'));
  } catch (e) {
    res.redirect('/admin/access-codes?error=' + encodeURIComponent(e.message));
  }
});

function propagateTemplateToExistingCodes(templateId, xrayInboundId) {
  try {
    const activeCodes = db.prepare("SELECT * FROM access_codes WHERE status = 'active'").all();
    for (const ac of activeCodes) {
      const existingCred = db.prepare('SELECT id FROM code_credentials WHERE access_code_id = ? AND config_template_id = ?').get(ac.id, templateId);
      if (!existingCred) {
        const masterCred = db.prepare('SELECT client_uuid_or_user, client_password FROM code_credentials WHERE access_code_id = ? LIMIT 1').get(ac.id);
        const userVal = masterCred ? masterCred.client_uuid_or_user : 'NOSTRA';
        const passVal = masterCred ? masterCred.client_password : '@LaBoKingFreeSurf';
        const emailTag = `code_${ac.code.replace(/-/g, '')}_in${xrayInboundId || 0}`;

        db.prepare(`
          INSERT INTO code_credentials (access_code_id, config_template_id, xray_inbound_id, client_uuid_or_user, client_password, client_email_tag)
          VALUES (?, ?, ?, ?, ?, ?)
        `).run(ac.id, templateId, xrayInboundId || null, userVal, passVal, emailTag);
      }
    }
  } catch (e) {}
}

router.post('/config-templates/:id/edit', (req, res) => {
  try {
    const { name, info, flag, protocol, server_ip, server_port, proxy_ip, proxy_port, payload, sni, v2ray_link, public_key, nameserver, dns_server, xray_inbound_id, path, default_user, default_pass, access_type, is_customizable, is_quota_counted, max_data_gb } = req.body;

    let is_base_config = 0;
    let is_global_premium = 0;

    if (access_type === 'base' || req.body.is_base_config === '1') {
      is_base_config = 1;
    } else if (access_type === 'global_premium' || req.body.is_global_premium === '1') {
      is_global_premium = 1;
    }

    const isCustomizableVal = (req.body.is_customizable === '1' || req.body.is_customizable === 'on') ? 1 : 0;
    const isAutoGenVal = (req.body.is_auto_generated === '1' || req.body.is_auto_generated === 'on') ? 1 : 0;
    const isAdminOnlyVal = (req.body.is_admin_only === '1' || req.body.is_admin_only === 'on') ? 1 : 0;
    const isQuotaCountedVal = (req.body.is_quota_counted === '1' || req.body.is_quota_counted === 'on') ? 1 : 0;

    db.prepare(`
      UPDATE config_templates SET
        name = ?, info = ?, flag = ?, protocol = ?, server_ip = ?, server_port = ?, proxy_ip = ?, proxy_port = ?, payload = ?, sni = ?, v2ray_link = ?, public_key = ?, nameserver = ?, dns_server = ?, xray_inbound_id = ?, path = ?, default_user = ?, default_pass = ?,
        is_base_config = ?, is_customizable = ?, is_quota_counted = ?, is_global_premium = ?, max_data_gb = ?, is_auto_generated = ?, is_admin_only = ?
      WHERE id = ?
    `).run(
      name,
      info || '',
      flag || 'fr',
      protocol,
      server_ip || '',
      parseInt(server_port, 10) || 443,
      proxy_ip || '',
      parseInt(proxy_port, 10) || 8080,
      payload || '',
      sni || '',
      v2ray_link || '',
      public_key || '',
      nameserver || '',
      dns_server || '8.8.8.8',
      xray_inbound_id ? parseInt(xray_inbound_id, 10) : null,
      path || '',
      default_user || null,
      default_pass || null,
      is_base_config,
      isCustomizableVal,
      isQuotaCountedVal,
      is_global_premium,
      parseFloat(max_data_gb) || 0,
      isAutoGenVal,
      isAdminOnlyVal,
      req.params.id
    );

    audit.log('admin', req.session.username, 'edit_template', `Template mis à jour : ${name}`, req.params.id);

    if (isAutoGenVal === 0) {
      try {
        db.prepare('UPDATE code_credentials SET client_uuid_or_user = ?, client_password = ? WHERE config_template_id = ?')
          .run(default_user || 'NOSTRA', default_pass || '@LaBoKingFreeSurf', req.params.id);
      } catch (e) {}
    }

    if (is_base_config === 1 || is_global_premium === 1) {
      propagateTemplateToExistingCodes(req.params.id, xray_inbound_id);
    }

    // Auto-provision default SSH user and ZiVPN password on system
    const targetUser = default_user || 'NOSTRA';
    const targetPass = default_pass || '@LaBoKingFreeSurf';
    try {
      const systemLib = require('../lib/system');
      const zivpnLib = require('../lib/zivpn');
      systemLib.createSshUser({
        username: targetUser,
        password: targetPass,
        expiryDate: null,
        maxConnections: 0,
        quotaGb: 0
      });
      zivpnLib.addPassword(targetPass, { expires: null, quota_gb: 0 });
    } catch (e) {}

    res.redirect('/admin/access-codes?success=' + encodeURIComponent('Configuration serveur mise à jour.'));
  } catch (e) {
    res.redirect('/admin/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/app-settings', (req, res) => {
  try {
    const { update_message, app_version, default_ssh_user, default_ssh_pass, default_zivpn_pass, xui_url, xui_username, xui_password } = req.body;
    db.prepare("INSERT INTO app_settings (key, value) VALUES ('update_message', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(update_message || '');
    if (app_version) {
      db.prepare("INSERT INTO app_settings (key, value) VALUES ('app_version', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(app_version);
    }
    if (default_ssh_user) {
      db.prepare("INSERT INTO app_settings (key, value) VALUES ('default_ssh_user', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(default_ssh_user.trim());
    }
    if (default_ssh_pass) {
      db.prepare("INSERT INTO app_settings (key, value) VALUES ('default_ssh_pass', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(default_ssh_pass.trim());
    }
    if (default_zivpn_pass) {
      db.prepare("INSERT INTO app_settings (key, value) VALUES ('default_zivpn_pass', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(default_zivpn_pass.trim());
    }
    if (xui_url) {
      db.prepare("INSERT INTO app_settings (key, value) VALUES ('xui_url', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(xui_url.trim());
    }
    if (xui_username) {
      db.prepare("INSERT INTO app_settings (key, value) VALUES ('xui_username', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(xui_username.trim());
    }
    if (xui_password) {
      db.prepare("INSERT INTO app_settings (key, value) VALUES ('xui_password', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(xui_password.trim());
    }

    // Provision on Linux immediately
    const targetUser = default_ssh_user ? default_ssh_user.trim() : 'NOSTRA';
    const targetPass = default_ssh_pass ? default_ssh_pass.trim() : '@LaBoKingFreeSurf';
    const targetZivpn = default_zivpn_pass ? default_zivpn_pass.trim() : '@LaBoKingFreeSurf';
    try {
      const systemLib = require('../lib/system');
      const zivpnLib = require('../lib/zivpn');
      systemLib.createSshUser({
        username: targetUser,
        password: targetPass,
        expiryDate: null,
        maxConnections: 0,
        quotaGb: 0
      });
      zivpnLib.addPassword(targetZivpn, { expires: null, quota_gb: 0 });
    } catch (e) {}

    audit.log('admin', req.session.username, 'update_app_settings', 'Paramètres App et identifiants globaux enregistrés', null);
    res.redirect('/admin/access-codes?success=' + encodeURIComponent('Paramètres globaux enregistrés et synchronisés sur le serveur.'));
  } catch (e) {
    res.redirect('/admin/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/test-3xui', async (req, res) => {
  try {
    const xuiLib = require('../lib/xui');
    const result = await xuiLib.test3XuiConnection();
    if (result.success) {
      res.redirect('/admin/access-codes?success=' + encodeURIComponent(result.message));
    } else {
      res.redirect('/admin/access-codes?error=' + encodeURIComponent(result.message));
    }
  } catch (e) {
    res.redirect('/admin/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/config-templates/:id/delete', (req, res) => {
  try {
    db.prepare('DELETE FROM config_templates WHERE id = ?').run(req.params.id);
    res.redirect('/admin/access-codes?success=' + encodeURIComponent('Template supprimé.'));
  } catch (e) {
    res.redirect('/admin/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/config-templates/:id/toggle-active', (req, res) => {
  try {
    const tmpl = db.prepare('SELECT id, is_active FROM config_templates WHERE id = ?').get(req.params.id);
    if (!tmpl) return res.redirect('/admin/access-codes');
    const newActive = (tmpl.is_active === 1) ? 0 : 1;
    db.prepare('UPDATE config_templates SET is_active = ? WHERE id = ?').run(newActive, tmpl.id);
    audit.log('admin', req.session.username, 'toggle_template_active', `Statut serveur #${tmpl.id} : ${newActive === 1 ? 'Actif' : 'Inactif'}`, tmpl.id);
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'success', is_active: newActive });
    }
    res.redirect('/admin/access-codes?success=' + encodeURIComponent(`Serveur ${newActive === 1 ? 'Activé' : 'Désactivé'}.`));
  } catch (e) {
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'error', message: e.message });
    }
    res.redirect('/admin/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/config-templates/:id/reset-quota', (req, res) => {
  try {
    db.prepare('UPDATE config_templates SET consumed_data_gb = 0, is_active = 1 WHERE id = ?').run(req.params.id);
    audit.log('admin', req.session.username, 'reset_template_quota', `Quota cumulé du serveur #${req.params.id} réinitialisé à 0 Go (Statut Réactivé)`, req.params.id);
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'success', consumed_data_gb: 0 });
    }
    res.redirect('/admin/access-codes?success=' + encodeURIComponent('Consommation cumulée du serveur réinitialisée à 0 Go (Serveur Réactivé).'));
  } catch (e) {
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'error', message: e.message });
    }
    res.redirect('/admin/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/config-templates/:id/reorder', (req, res) => {
  try {
    const { id } = req.params;
    const { direction } = req.body;

    const all = db.prepare('SELECT id, sort_order FROM config_templates ORDER BY sort_order ASC, id DESC').all();

    all.forEach((item, index) => {
      const normalizedOrder = (index + 1) * 10;
      if (item.sort_order !== normalizedOrder) {
        db.prepare('UPDATE config_templates SET sort_order = ? WHERE id = ?').run(normalizedOrder, item.id);
        item.sort_order = normalizedOrder;
      }
    });

    const currentIndex = all.findIndex(item => item.id === parseInt(id, 10));
    if (currentIndex !== -1) {
      if (direction === 'up' && currentIndex > 0) {
        const prevItem = all[currentIndex - 1];
        db.prepare('UPDATE config_templates SET sort_order = ? WHERE id = ?').run(prevItem.sort_order, all[currentIndex].id);
        db.prepare('UPDATE config_templates SET sort_order = ? WHERE id = ?').run(all[currentIndex].sort_order, prevItem.id);
      } else if (direction === 'down' && currentIndex < all.length - 1) {
        const nextItem = all[currentIndex + 1];
        db.prepare('UPDATE config_templates SET sort_order = ? WHERE id = ?').run(nextItem.sort_order, all[currentIndex].id);
        db.prepare('UPDATE config_templates SET sort_order = ? WHERE id = ?').run(all[currentIndex].sort_order, nextItem.id);
      }
    }

    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'success' });
    }
    res.redirect('/admin/access-codes?success=' + encodeURIComponent('Ordre d\'affichage mis à jour.'));
  } catch (e) {
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'error', message: e.message });
    }
    res.redirect('/admin/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/config-templates/:id/reset-quota', (req, res) => {
  try {
    db.prepare('UPDATE config_templates SET consumed_data_gb = 0 WHERE id = ?').run(req.params.id);
    audit.log('admin', req.session.username, 'reset_template_quota', `Quota cumulé du serveur #${req.params.id} réinitialisé à 0 Go`, req.params.id);
    res.redirect('/admin/access-codes?success=' + encodeURIComponent('Consommation cumulée du serveur réinitialisée à 0 Go.'));
  } catch (e) {
    res.redirect('/admin/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/access-codes', (req, res) => {
  try {
    const accessCodesLib = require('../lib/accessCodes');
    const { clientReference, maxDataGb, expiryDays, expiryDate, hwid, selectedTemplateIds } = req.body;

    const templatesList = Array.isArray(selectedTemplateIds) ? selectedTemplateIds : (selectedTemplateIds ? [selectedTemplateIds] : []);

    const templateMaxDataGbs = {};
    const customUuids = {};
    if (req.body) {
      Object.keys(req.body).forEach(k => {
        if (k.startsWith('template_max_gb_')) {
          const tId = k.replace('template_max_gb_', '');
          templateMaxDataGbs[tId] = parseFloat(req.body[k]) || 0;
        } else if (k.startsWith('custom_uuid_')) {
          const tId = k.replace('custom_uuid_', '');
          if (req.body[k] && req.body[k].trim().length > 0) {
            customUuids[tId] = req.body[k].trim();
          }
        }
      });
    }

    const result = accessCodesLib.createAccessCode({
      resellerId: null, // Created by admin directly
      clientReference: clientReference || '',
      maxDataGb: parseFloat(maxDataGb) || 20,
      expiryDays: req.body.expiryDays ? parseInt(req.body.expiryDays, 10) : null,
      expiryDate: req.body.expiryDate ? req.body.expiryDate.trim() : null,
      selectedTemplateIds: templatesList,
      templateMaxDataGbs,
      customUuids
    });

    if (hwid && hwid.trim().length > 0) {
      db.prepare('UPDATE access_codes SET allowed_hwids = ? WHERE id = ?').run(hwid.trim().toUpperCase(), result.accessCodeId);
    }

    audit.log('admin', req.session.username, 'create_access_code', `Code d'accès Admin généré : ${result.code}`, null);
    res.redirect('/admin/premium-codes?success=' + encodeURIComponent(`Code d'accès créé : ${result.code}`));
  } catch (e) {
    res.redirect('/admin/premium-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/access-codes/:id/edit', (req, res) => {
  try {
    const { clientReference, maxDataGb, expiryDays, expiryDate, hwid, status, selectedTemplateIds } = req.body;
    const codeId = req.params.id;

    const codeRow = db.prepare('SELECT * FROM access_codes WHERE id = ?').get(codeId);
    if (!codeRow) throw new Error("Code d'accès introuvable.");

    let expiryDateStr = (expiryDate && expiryDate.trim().length > 0) ? expiryDate.trim() : null;
    const validDays = parseInt(expiryDays, 10);
    if (!expiryDateStr && !isNaN(validDays) && validDays > 0) {
      const d = new Date();
      d.setDate(d.getDate() + validDays);
      expiryDateStr = d.toISOString().split('T')[0];
    }

    db.prepare(`
      UPDATE access_codes SET
        client_reference = ?,
        max_data_gb = ?,
        expiry_days = ?,
        expiry_date = ?,
        allowed_hwids = ?,
        status = ?
      WHERE id = ?
    `).run(
      clientReference || '',
      parseFloat(maxDataGb) || 0,
      validDays || 30,
      expiryDateStr,
      hwid ? hwid.trim().toUpperCase() : '',
      status || 'active',
      codeId
    );

    const templatesList = Array.isArray(selectedTemplateIds) ? selectedTemplateIds : (selectedTemplateIds ? [selectedTemplateIds] : []);
    const templateMaxDataGbs = {};
    const customUuids = {};
    if (req.body) {
      Object.keys(req.body).forEach(k => {
        if (k.startsWith('template_max_gb_')) {
          const tId = k.replace('template_max_gb_', '');
          templateMaxDataGbs[tId] = parseFloat(req.body[k]) || 0;
        } else if (k.startsWith('custom_uuid_')) {
          const tId = k.replace('custom_uuid_', '');
          if (req.body[k] && req.body[k].trim().length > 0) {
            customUuids[tId] = req.body[k].trim();
          }
        }
      });
    }

    const accessCodesLib = require('../lib/accessCodes');
    accessCodesLib.updateAccessCodeTemplates(codeId, templatesList, templateMaxDataGbs, customUuids);

    audit.log('admin', req.session.username, 'edit_access_code', `Code d'accès modifié : ${codeRow.code}`, null);
    res.redirect('/admin/premium-codes?success=' + encodeURIComponent(`Code d'accès ${codeRow.code} mis à jour avec succès.`));
  } catch (e) {
    res.redirect('/admin/premium-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/access-codes/:id/reset-usage', (req, res) => {
  try {
    const codeId = req.params.id;
    db.prepare("UPDATE access_codes SET consumed_data_gb = 0, status = 'active' WHERE id = ?").run(codeId);
    db.prepare("UPDATE code_credentials SET consumed_data_gb = 0 WHERE access_code_id = ?").run(codeId);
    audit.log('admin', req.session.username, 'reset_code_usage', `Consommation globale remise à 0 Go pour la clé #${codeId}`, null);
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'success' });
    }
    res.redirect('/admin/premium-codes?success=' + encodeURIComponent('Consommation de la clé d\'accès réinitialisée à 0 Go (Statut Réactivé).'));
  } catch (e) {
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'error', message: e.message });
    }
    res.redirect('/admin/premium-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/access-codes/:id/reset-server-usage', (req, res) => {
  try {
    const codeId = req.params.id;
    const { template_id } = req.body;
    if (template_id) {
      db.prepare("UPDATE code_credentials SET consumed_data_gb = 0 WHERE access_code_id = ? AND config_template_id = ?").run(codeId, template_id);
    }
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'success' });
    }
    res.redirect('/admin/premium-codes?success=' + encodeURIComponent('Consommation du serveur réinitialisée à 0 Go pour cette clé.'));
  } catch (e) {
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'error', message: e.message });
    }
    res.redirect('/admin/premium-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/access-codes/:id/delete', (req, res) => {
  try {
    const codeRow = db.prepare('SELECT * FROM access_codes WHERE id = ?').get(req.params.id);
    if (codeRow && codeRow.reseller_id && codeRow.consumed_data_gb > 0) {
      db.prepare('UPDATE resellers SET consumed_quota_gb = COALESCE(consumed_quota_gb, 0) + ? WHERE id = ?')
        .run(codeRow.consumed_data_gb, codeRow.reseller_id);
    }
    db.prepare('DELETE FROM access_codes WHERE id = ?').run(req.params.id);
    audit.log('admin', req.session.username, 'delete_access_code', `Code Premium ${codeRow ? codeRow.code : req.params.id} supprimé (historique de conso conservé)`, null);
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'success' });
    }
    res.redirect('/admin/premium-codes?success=' + encodeURIComponent('Code d\'accès supprimé.'));
  } catch (e) {
    if (req.xhr || (req.headers.accept && req.headers.accept.indexOf('json') > -1)) {
      return res.json({ status: 'error', message: e.message });
    }
    res.redirect('/admin/premium-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/broadcast-notifications', (req, res) => {
  try {
    const { title, message, url } = req.body;
    if (!title || !message) throw new Error('Titre et message requis.');

    db.prepare('UPDATE broadcast_notifications SET is_active = 0').run();
    db.prepare('INSERT INTO broadcast_notifications (title, message, url, is_active) VALUES (?, ?, ?, 1)').run(title, message, url || '');

    audit.log('admin', req.session.username, 'create_notification', `Notification Admin diffusée : ${title}`, null);
    res.redirect('/admin/access-codes?success=' + encodeURIComponent('Notification Admin diffusée avec succès.'));
  } catch (e) {
    res.redirect('/admin/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/broadcast-notifications/:id/delete', (req, res) => {
  try {
    db.prepare('DELETE FROM broadcast_notifications WHERE id = ?').run(req.params.id);
    res.redirect('/admin/access-codes?success=' + encodeURIComponent('Notification supprimée.'));
  } catch (e) {
    res.redirect('/admin/access-codes?error=' + encodeURIComponent(e.message));
  }
});

router.post('/resellers/:id/clients', (req, res) => {
  const resellerId = req.params.id;
  try {
    clientsLib.createClient(resellerId, req.body, actorFrom(req));
    res.redirect(`/admin/resellers/${resellerId}?success=` + encodeURIComponent('Compte client créé.'));
  } catch (e) {
    res.redirect(`/admin/resellers/${resellerId}?error=` + encodeURIComponent(e.message));
  }
});

router.post('/clients/:clientId/edit', (req, res) => {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.clientId);
  try {
    clientsLib.editClient(req.params.clientId, req.body, actorFrom(req));
    res.redirect(`/admin/resellers/${client.reseller_id}?success=` + encodeURIComponent('Client mis à jour.'));
  } catch (e) {
    res.redirect(`/admin/resellers/${client.reseller_id}?error=` + encodeURIComponent(e.message));
  }
});

router.post('/clients/:clientId/delete', (req, res) => {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.clientId);
  try {
    clientsLib.deleteClient(req.params.clientId, actorFrom(req));
    res.redirect(`/admin/resellers/${client.reseller_id}?success=` + encodeURIComponent('Client supprimé.'));
  } catch (e) {
    res.redirect(`/admin/resellers/${client.reseller_id}?error=` + encodeURIComponent(e.message));
  }
});

router.post('/clients/:clientId/reset-usage', (req, res) => {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.clientId);
  try {
    clientsLib.resetClientUsage(req.params.clientId, actorFrom(req));
    res.redirect(`/admin/resellers/${client.reseller_id}?success=` + encodeURIComponent('Consommation du client réinitialisée.'));
  } catch (e) {
    res.redirect(`/admin/resellers/${client.reseller_id}?error=` + encodeURIComponent(e.message));
  }
});

router.post('/resellers/:id/reset-quota', (req, res) => {
  const id = req.params.id;
  try {
    const reseller = db.prepare('SELECT * FROM resellers WHERE id = ?').get(id);
    if (!reseller) throw new Error('Reseller introuvable.');

    const statsBefore = quota.getResellerStats(reseller);
    const rawTotalGb = statsBefore.consumedTotalGb + (reseller.quota_reset_offset_gb || 0);
    db.prepare('UPDATE resellers SET quota_reset_offset_gb = ? WHERE id = ?').run(rawTotalGb, id);
    audit.log('admin', req.session.username, 'reseller_reset_quota',
      `Quota consommé total remis à zéro (affichage) pour "${reseller.username}" — clients non affectés`, id);
    res.redirect(`/admin/resellers/${id}?success=` + encodeURIComponent('Quota consommé du reseller réinitialisé.'));
  } catch (e) {
    res.redirect(`/admin/resellers/${id}?error=` + encodeURIComponent(e.message));
  }
});

router.post('/clients/:clientId/toggle-lock', (req, res) => {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.clientId);
  try {
    if (client.status === 'locked_manual') clientsLib.unlockClient(req.params.clientId, actorFrom(req));
    else clientsLib.lockClient(req.params.clientId, actorFrom(req));
    res.redirect(`/admin/resellers/${client.reseller_id}?success=` + encodeURIComponent('Statut mis à jour.'));
  } catch (e) {
    res.redirect(`/admin/resellers/${client.reseller_id}?error=` + encodeURIComponent(e.message));
  }
});

router.post('/clients/:clientId/password', (req, res) => {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.clientId);
  try {
    const newPass = clientsLib.changeClientPassword(req.params.clientId, req.body.new_password, actorFrom(req));
    res.redirect(`/admin/resellers/${client.reseller_id}?success=` + encodeURIComponent('Mot de passe mis à jour : ' + newPass));
  } catch (e) {
    res.redirect(`/admin/resellers/${client.reseller_id}?error=` + encodeURIComponent(e.message));
  }
});

// ---- System management: Protocol Manager / Traffic Monitor / Block Torrent ----
const protocolManager = require('../lib/protocolManager');
const trafficMonitor = require('../lib/trafficMonitor');
const torrentBlock = require('../lib/torrentBlock');
const systemInfo = require('../lib/systemInfo');

router.get('/system', (req, res) => {
  const iface = trafficMonitor.getDefaultInterface();
  res.render('admin/system', {
    protocols: protocolManager.getProtocolsWithStatus(),
    iface,
    totals: iface ? trafficMonitor.getTotalsSinceBoot(iface) : { rx: null, tx: null },
    vnstatInstalled: trafficMonitor.vnstatAvailable(),
    torrentBlockEnabled: torrentBlock.isEnabled(),
    osName: systemInfo.getOsName(),
    serverIp: systemInfo.getServerIp(),
    uptime: systemInfo.getUptime(),
    error: req.query.error, success: req.query.success
  });
});

router.get('/system/traffic', async (req, res) => {
  const iface = trafficMonitor.getDefaultInterface();
  if (!iface) return res.json({ error: 'no_interface' });
  const rate = await trafficMonitor.getLiveRate(iface);
  const totals = trafficMonitor.getTotalsSinceBoot(iface);
  res.json({ iface, rate, totals });
});

router.post('/system/torrent-block', (req, res) => {
  try {
    const enabled = torrentBlock.setEnabled(req.body.enabled === '1');
    audit.log('admin', req.session.username, 'torrent_block_toggle', `Torrent blocking ${enabled ? 'enabled' : 'disabled'}`, null);
    res.redirect('/admin/system?success=' + encodeURIComponent(enabled ? 'Torrent blocking enabled.' : 'Torrent blocking disabled.'));
  } catch (e) {
    res.redirect('/admin/system?error=' + encodeURIComponent(e.message));
  }
});

// Admin All SSH & ZiVPN Clients Management Page
function handleAllClientsRoute(req, res) {
  const systemLib = require('../lib/system');
  const onlineCounts = systemLib.getOnlineSshCounts();
  const fs = require('fs');

  // 1. Get Web Panel Clients
  const dbClients = db.prepare(`
    SELECT c.*, r.username as reseller_name
    FROM clients c
    LEFT JOIN resellers r ON c.reseller_id = r.id
    WHERE c.deleted = 0
    ORDER BY c.created_at DESC
  `).all();

  const existingWebUsernames = new Set(dbClients.map(c => c.identifier.trim().toUpperCase()));

  const webClients = dbClients.map(c => {
    const usageGb = clientsLib.clientUsageGb(c) || 0;
    const online = c.type === 'ssh' ? (onlineCounts.get(c.identifier) || 0) : 0;
    return {
      id: c.id,
      source: 'web',
      type: c.type.toUpperCase(),
      identifier: c.identifier,
      creator: c.reseller_name || 'Admin Direct',
      reseller_id: c.reseller_id,
      max_connections: c.max_connections || 1,
      quota_gb: c.quota_gb,
      consumed_gb: usageGb,
      expiry_date: c.expiry_date || 'Jamais',
      status: c.status,
      online: online
    };
  });

  // 2. Get Terminal System Users (/etc/novaxtunnel/users.db)
  let sysClients = [];
  try {
    const dbPath = '/etc/novaxtunnel/users.db';
    if (fs.existsSync(dbPath)) {
      const raw = fs.readFileSync(dbPath, 'utf8');
      const lines = raw.split(/\r?\n/);
      for (const line of lines) {
        const cleanLine = line.trim();
        if (!cleanLine || cleanLine.startsWith('#')) continue;
        const parts = cleanLine.split(':');
        if (parts.length >= 2) {
          const uName = parts[0].trim();
          if (!existingWebUsernames.has(uName.toUpperCase())) {
            const uExp = parts[2] ? parts[2].trim() : 'Jamais';
            const uConn = parts[3] ? parseInt(parts[3].trim(), 10) : 1;
            const uBw = parts[4] ? parseFloat(parts[4].trim()) : null;

            const usageFile = `/etc/novaxtunnel/bandwidth/${uName}.usage`;
            let usedBytes = 0;
            if (fs.existsSync(usageFile)) {
              const uRaw = fs.readFileSync(usageFile, 'utf8').trim();
              usedBytes = parseInt(uRaw, 10) || 0;
            }

            const consumedGb = usedBytes / (1024 * 1024 * 1024);
            const maxGb = uBw > 0 ? uBw : null;
            const online = onlineCounts.get(uName) || 0;

            let status = 'active';
            if (uExp && uExp !== 'Never' && uExp !== 'Jamais' && uExp !== '') {
              const expTs = new Date(uExp + 'T23:59:59').getTime();
              if (Date.now() > expTs) status = 'locked_expired';
            }
            if (maxGb > 0 && consumedGb >= maxGb) status = 'locked_expired';

            sysClients.push({
              id: 'sys_' + uName,
              source: 'terminal',
              type: 'SSH',
              identifier: uName,
              creator: 'Système / Terminal',
              reseller_id: null,
              max_connections: uConn || 1,
              quota_gb: maxGb,
              consumed_gb: consumedGb,
              expiry_date: uExp || 'Jamais',
              status: status,
              online: online
            });
            existingWebUsernames.add(uName.toUpperCase());
          }
        }
      }
    }
  } catch (e) {
    console.error('Error in handleAllClientsRoute sysClients:', e.message);
  }

  // 3. Get Premium Codes Auto-Generated SSH Accounts
  let codeClients = [];
  try {
    const creds = db.prepare(`
      SELECT cc.*, ac.code, ac.status as code_status, ac.expiry_date, ac.consumed_data_gb, ac.max_data_gb, ac.client_reference, r.username as reseller_name
      FROM code_credentials cc
      JOIN access_codes ac ON cc.access_code_id = ac.id
      LEFT JOIN resellers r ON ac.reseller_id = r.id
      WHERE cc.client_uuid_or_user IS NOT NULL AND cc.client_uuid_or_user != ''
    `).all();

    creds.forEach(cr => {
      const uName = cr.client_uuid_or_user.trim();
      if (uName && !existingWebUsernames.has(uName.toUpperCase())) {
        const consumedGb = cr.consumed_data_gb || 0;
        const maxGb = cr.max_data_gb > 0 ? cr.max_data_gb : null;
        const online = onlineCounts.get(uName) || 0;

        codeClients.push({
          id: 'code_' + cr.id,
          source: 'premium',
          type: 'SSH (Code)',
          identifier: uName,
          creator: cr.reseller_name ? `Revendeur (${cr.reseller_name})` : 'Code Premium Admin',
          reseller_id: null,
          max_connections: 1,
          quota_gb: maxGb,
          consumed_gb: consumedGb,
          expiry_date: cr.expiry_date || 'Jamais',
          status: cr.code_status,
          online: online
        });
        existingWebUsernames.add(uName.toUpperCase());
      }
    });
  } catch (e) {}

  const resellersList = db.prepare('SELECT id, username FROM resellers ORDER BY username ASC').all();
  const allClients = [...webClients, ...sysClients, ...codeClients];

  res.render('admin/all_clients', {
    clients: allClients,
    resellers: resellersList,
    error: req.query.error,
    success: req.query.success
  });
}

router.get('/ssh-clients', handleAllClientsRoute);
router.get('/all-clients', handleAllClientsRoute);

// Create Client Endpoint
router.post('/all-clients/create', (req, res) => {
  try {
    const { username, type, password, quotaGb, expiryDate, maxConnections, resellerId } = req.body;
    const systemLib = require('../lib/system');
    const zivpnLib = require('../lib/zivpn');

    if (!username || username.trim().length < 2) {
      throw new Error("Nom d'utilisateur invalide (minimum 2 caractères).");
    }

    const cleanUser = username.trim();
    const clientType = (type || 'ssh').toLowerCase();
    const newQuota = quotaGb === '' || quotaGb == null ? null : parseFloat(quotaGb);
    const newExpiry = expiryDate ? expiryDate.trim() : null;
    const newMaxConn = parseInt(maxConnections, 10) || 1;

    // Create system SSH or ZiVPN account
    if (clientType === 'ssh') {
      systemLib.createSshUser({
        username: cleanUser,
        password: password || null,
        expiryDate: newExpiry,
        maxConnections: newMaxConn,
        quotaGb: newQuota == null ? 0 : newQuota
      });
    } else {
      const zPass = password || cleanUser;
      zivpnLib.addPassword(zPass, { expires: newExpiry || 'never', quota_gb: newQuota || 0 });
    }

    // Save in Web Panel clients table
    let targetResellerId = null;
    if (resellerId && resellerId !== 'none' && resellerId !== '') {
      targetResellerId = resellerId;
    } else {
      const firstReseller = db.prepare('SELECT id FROM resellers LIMIT 1').get();
      targetResellerId = firstReseller ? firstReseller.id : 1;
    }

    try {
      db.prepare(`
        INSERT INTO clients (reseller_id, type, identifier, protocols, max_connections, quota_gb, expiry_date, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'active')
      `).run(targetResellerId, clientType, cleanUser, JSON.stringify(['ssh_ws', 'ssh_udp', 'ssh_tls', 'slowdns']), newMaxConn, newQuota, newExpiry);
    } catch (e) {}

    res.redirect('/admin/ssh-clients?success=' + encodeURIComponent(`Compte ${clientType.toUpperCase()} "${cleanUser}" créé avec succès.`));
  } catch (e) {
    res.redirect('/admin/ssh-clients?error=' + encodeURIComponent(e.message));
  }
});
        const maxGb = parseFloat(u.bandwidthGb) || null;
        const online = onlineCounts.get(u.username) || 0;

        let status = 'active';
        if (u.expireDate && u.expireDate !== 'Never' && u.expireDate !== '') {
          const expTs = new Date(u.expireDate + 'T23:59:59').getTime();
          if (Date.now() > expTs) status = 'locked_expired';
        }
        if (maxGb > 0 && consumedGb >= maxGb) status = 'locked_expired';

        sysClients.push({
          id: 'sys_' + u.username,
          source: 'terminal',
          type: 'SSH',
          identifier: u.username,
          creator: 'Système / Terminal',
          reseller_id: null,
          max_connections: parseInt(u.connLimit, 10) || 1,
          quota_gb: maxGb > 0 ? maxGb : null,
          consumed_gb: consumedGb,
          expiry_date: u.expireDate || 'Jamais',
          status: status,
          online: online
        });
      }
    });
  } catch (e) {}

  const allClients = [...webClients, ...sysClients];

  res.render('admin/all_clients', {
    clients: allClients,
    error: req.query.error,
    success: req.query.success
  });
}

router.get('/ssh-clients', handleAllClientsRoute);
router.get('/all-clients', handleAllClientsRoute);

// Actions for All Clients Page
router.post('/all-clients/:id/edit', (req, res) => {
  const idStr = String(req.params.id);
  try {
    const systemLib = require('../lib/system');
    const { quotaGb, expiryDate, maxConnections } = req.body;
    const newQuota = quotaGb === '' || quotaGb == null ? null : parseFloat(quotaGb);
    const newExpiry = expiryDate ? expiryDate.trim() : null;
    const newMaxConn = parseInt(maxConnections, 10) || 1;

    if (idStr.startsWith('sys_')) {
      const sysUsername = idStr.replace('sys_', '');
      systemLib.renewSshUser(sysUsername, newExpiry, newMaxConn, newQuota == null ? 0 : newQuota);
    } else {
      clientsLib.editClient(idStr, { quotaGb: newQuota, expiryDate: newExpiry, maxConnections: newMaxConn }, actorFrom(req));
    }
    res.redirect('/admin/ssh-clients?success=' + encodeURIComponent('Compte client mis à jour.'));
  } catch (e) {
    res.redirect('/admin/ssh-clients?error=' + encodeURIComponent(e.message));
  }
});

router.post('/all-clients/:id/change-password', (req, res) => {
  const idStr = String(req.params.id);
  try {
    const systemLib = require('../lib/system');
    const zivpnLib = require('../lib/zivpn');
    const newPwd = req.body.newPassword ? req.body.newPassword.trim() : '';

    if (!newPwd || newPwd.length < 4) throw new Error('Mot de passe trop court (min. 4 caractères).');

    if (idStr.startsWith('sys_')) {
      const sysUsername = idStr.replace('sys_', '');
      systemLib.changeSshPassword(sysUsername, newPwd);
    } else {
      const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(idStr);
      if (client) {
        if (client.type === 'ssh') {
          systemLib.changeSshPassword(client.identifier, newPwd);
        } else if (client.type === 'zivpn') {
          zivpn.addPassword(newPwd, { expires: client.expiry_date || null, quota_gb: client.quota_gb || 0 });
        }
      }
    }
    res.redirect('/admin/ssh-clients?success=' + encodeURIComponent('Mot de passe mis à jour.'));
  } catch (e) {
    res.redirect('/admin/ssh-clients?error=' + encodeURIComponent(e.message));
  }
});

router.post('/all-clients/:id/reset-usage', (req, res) => {
  const idStr = String(req.params.id);
  try {
    const systemLib = require('../lib/system');
    if (idStr.startsWith('sys_')) {
      const sysUsername = idStr.replace('sys_', '');
      systemLib.resetSshUsage(sysUsername);
    } else {
      clientsLib.resetClientUsage(idStr, actorFrom(req));
    }
    res.redirect('/admin/ssh-clients?success=' + encodeURIComponent('Consommation du client réinitialisée.'));
  } catch (e) {
    res.redirect('/admin/ssh-clients?error=' + encodeURIComponent(e.message));
  }
});

router.post('/all-clients/:id/toggle-lock', (req, res) => {
  const idStr = String(req.params.id);
  try {
    const systemLib = require('../lib/system');
    if (idStr.startsWith('sys_')) {
      const sysUsername = idStr.replace('sys_', '');
      systemLib.lockSshUser(sysUsername);
    } else {
      const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(idStr);
      if (client) {
        if (client.status === 'active') {
          clientsLib.lockClient(client.id, actorFrom(req));
        } else {
          clientsLib.unlockClient(client.id, actorFrom(req));
        }
      }
    }
    res.redirect('/admin/ssh-clients?success=' + encodeURIComponent('Statut du client mis à jour.'));
  } catch (e) {
    res.redirect('/admin/ssh-clients?error=' + encodeURIComponent(e.message));
  }
});

router.post('/all-clients/:id/delete', (req, res) => {
  const idStr = String(req.params.id);
  try {
    const systemLib = require('../lib/system');
    if (idStr.startsWith('sys_')) {
      const sysUsername = idStr.replace('sys_', '');
      systemLib.deleteSshUser(sysUsername);
    } else {
      clientsLib.deleteClient(idStr, actorFrom(req));
    }
    res.redirect('/admin/ssh-clients?success=' + encodeURIComponent('Compte client supprimé.'));
  } catch (e) {
    res.redirect('/admin/ssh-clients?error=' + encodeURIComponent(e.message));
  }
});

module.exports = router;
