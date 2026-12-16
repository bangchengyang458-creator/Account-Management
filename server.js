require('dotenv').config();
const express = require('express');
const QRCode = require('qrcode');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const { rateLimit, ipKeyGenerator } = require('express-rate-limit');
const XLSX = require('xlsx');

const app = express();
// Railway runs the app behind its ingress proxy; trust one proxy hop so rate limiting
// and client IP handling work correctly.
app.set('trust proxy', 1);
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) throw new Error('JWT_SECRET must be set and at least 32 characters.');
if (!process.env.DATABASE_URL) throw new Error('DATABASE_URL is required. Attach Railway PostgreSQL.');
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false } });
const MODULES = ['hr','finding','chatting','resources','work_numbers','country','holidays','devices'];
async function isTeamModule(module){const m=String(module||'').match(/^team_(\d+)$/);if(!m)return false;const r=await pool.query('SELECT 1 FROM custom_teams WHERE id=$1',[m[1]]);return !!r.rowCount;}
const SECRET_KEYS = /password|verification_code|2fa_secret|recovery_code/i;
// Keep platform labels consistent on the server as well as in the browser.
function canonicalPlatformValue(value) {
  const raw = String(value ?? '').trim();
  if (!raw) return '';
  const key = raw.toLowerCase().replace(/[\s._-]+/g, '');
  if (['xwalle', 'xwallet'].includes(key)) return 'XWALLET';
  return raw.toUpperCase();
}
function encryptValue(value) { const iv=crypto.randomBytes(12); const key=crypto.createHash('sha256').update(JWT_SECRET).digest(); const cipher=crypto.createCipheriv('aes-256-gcm',key,iv); const encrypted=Buffer.concat([cipher.update(String(value),'utf8'),cipher.final()]); return `enc:v1:${iv.toString('base64')}:${cipher.getAuthTag().toString('base64')}:${encrypted.toString('base64')}`; }
function protectData(data) { const out={}; for(const [k,v] of Object.entries(data||{})) out[k]=SECRET_KEYS.test(k)&&v!==''&&v!=null&&!String(v).startsWith('enc:v1:')?encryptValue(v):v; return out; }
function decryptValue(value) { if(!String(value||'').startsWith('enc:v1:')) return value; const [,ver,ivB64,tagB64,dataB64]=String(value).split(':'); const key=crypto.createHash('sha256').update(JWT_SECRET).digest(); const decipher=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(ivB64,'base64')); decipher.setAuthTag(Buffer.from(tagB64,'base64')); return Buffer.concat([decipher.update(Buffer.from(dataB64,'base64')),decipher.final()]).toString('utf8'); }
function maskData(data) { const out={}; for(const [k,v] of Object.entries(data||{})) out[k]=SECRET_KEYS.test(k)&&v? '••••••':v; return out; }
function publicRecord(row, role='viewer') { const data={...(row.data||{})}; if(data.platform_nickname)data.platform_nickname=canonicalPlatformValue(data.platform_nickname); if(PRIVILEGED.includes(role)){for(const [k,v] of Object.entries(data))if(SECRET_KEYS.test(k)&&v)data[k]=decryptValue(v);}else return {...row,data:maskData(data)}; return {...row,data}; }
const PRIVILEGED = ['super_admin','admin'];
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '5mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/api/auth/login', rateLimit({
  windowMs: 15 * 60 * 1000, limit: 15, standardHeaders: true, legacyHeaders: false,
  // Throttle each username per client IP, rather than all staff sharing one office IP.
  keyGenerator: req => `${ipKeyGenerator(req.ip)}:${String(req.body?.username||'').trim().toLowerCase().slice(0,120)}`,
  handler: (_req,res) => res.status(429).json({error:'Too many login attempts for this account. Please wait 15 minutes before trying again.',code:'LOGIN_RATE_LIMIT'})
}));

async function init() {
  const sql = fs.readFileSync(path.join(__dirname, 'migrations/001_init.sql'), 'utf8');
  await pool.query(sql);
  const username = process.env.SEED_ADMIN_USERNAME || 'admin';
  const password = process.env.SEED_ADMIN_PASSWORD;
  const existing = await pool.query('SELECT id FROM users WHERE username=$1', [username]);
  if (!existing.rowCount) {
    if (!password || password.length < 12) throw new Error('Set SEED_ADMIN_PASSWORD (minimum 12 characters) for first deployment.');
    const hash = await bcrypt.hash(password, 12);
    await pool.query('INSERT INTO users(username,display_name,password_hash,role) VALUES($1,$2,$3,$4)', [username, 'Super Administrator', hash, 'super_admin']);
    console.log(`Seeded super administrator: ${username}.`);
  } else if (process.env.SEED_ADMIN_RESET === 'true') {
    if (!password || password.length < 12) throw new Error('SEED_ADMIN_RESET=true requires SEED_ADMIN_PASSWORD (minimum 12 characters).');
    const hash = await bcrypt.hash(password, 12);
    await pool.query("UPDATE users SET password_hash=$1, role='super_admin', active=TRUE, updated_at=NOW() WHERE id=$2", [hash, existing.rows[0].id]);
    console.log(`Super administrator password reset completed for ${username}. IMPORTANT: remove SEED_ADMIN_RESET or set it to false in Railway Variables after this deployment.`);
  }
}
function signToken(user) { return jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '12h' }); }
const PERMISSION_MODULES = ['hr','payroll','finding','chatting','resources','work_numbers','devices','country','holidays','search','assignments','users','audit'];
function auth(req,res,next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i,'') || req.cookies?.session;
  if (!token) return res.status(401).json({ error: 'Authentication required.' });
  let payload;
  try { payload = jwt.verify(token, JWT_SECRET); }
  catch { return res.status(401).json({ error: 'Session expired. Please sign in again.' }); }
  // Keep V1.7.4's proven token-validation path. Load the current account and
  // workspace permissions only after JWT verification; optional plan metadata
  // must never invalidate an otherwise valid login session.
  (async()=>{
    const q=await pool.query('SELECT * FROM users WHERE id=$1 AND active=TRUE LIMIT 1',[payload.id]);
    if(!q.rowCount)return res.status(401).json({error:'Account disabled.'});
    const row=q.rows[0];
    let workspace=null,plan=null;
    if(row.workspace_id){
      try{
        const w=await pool.query('SELECT id,enabled_modules,login_expires_at,plan_tier,billing_cycle,telegram_contact FROM workspaces WHERE id=$1 LIMIT 1',[row.workspace_id]);
        workspace=w.rows[0]||null;
        if(workspace?.plan_tier){
          const p=await pool.query('SELECT employee_limit,admin_limit,monthly_price,yearly_price,lifetime_price FROM plan_catalog WHERE plan_key=$1 LIMIT 1',[workspace.plan_tier]);
          plan=p.rows[0]||null;
        }
      }catch(metadataError){
        console.error('Workspace metadata lookup failed; retaining authenticated session:',metadataError);
      }
    }
    const studioExpired=row.role!=='super_admin'&&!!workspace?.login_expires_at&&new Date(workspace.login_expires_at)<=new Date();
    const isAccessStatusRequest=String(req.originalUrl||'').split('?')[0]==='/api/auth/access-status';
    if(studioExpired&&!isAccessStatusRequest){
      const plans=await pool.query("SELECT plan_key,plan_name,monthly_price,yearly_price,lifetime_price,employee_limit,admin_limit FROM plan_catalog ORDER BY CASE plan_key WHEN 'starter' THEN 1 WHEN 'professional' THEN 2 ELSE 3 END");
      return res.status(403).json({
        error:'This studio login has expired. Choose an upgrade plan to renew access.',
        code:'STUDIO_EXPIRED',
        telegram_contact:workspace.telegram_contact||'',
        quota:{used:0,limit:0,kind:'account',plan_tier:workspace.plan_tier},
        plans:plans.rows
      });
    }
    req.user={
      ...payload,role:row.role,username:row.username,active:row.active,workspace_id:row.workspace_id||null,
      module_permissions:row.module_permissions||{},feature_permissions:row.module_permissions?._features||{},
      workspace_modules:Array.isArray(workspace?.enabled_modules)?workspace.enabled_modules:PERMISSION_MODULES,
      plan_tier:workspace?.plan_tier||null,billing_cycle:workspace?.billing_cycle||null,
      login_expires_at:workspace?.login_expires_at||null,telegram_contact:workspace?.telegram_contact||'',
      employee_limit:plan?.employee_limit??null,admin_limit:plan?.admin_limit??null,
      monthly_price:plan?.monthly_price??null,yearly_price:plan?.yearly_price??null,lifetime_price:plan?.lifetime_price??null
    };
    next();
  })().catch(error=>{
    console.error('Authentication middleware failed:',error);
    return res.status(500).json({error:'Unable to load the authenticated account. Check Railway database logs.'});
  });
}
const isPrivileged = req => PRIVILEGED.includes(req.user.role) || req.user.role === 'super_admin';
function requireAdmin(req,res,next) { if (!['super_admin','admin'].includes(req.user.role)) return res.status(403).json({error:'Administrator permission required.'}); next(); }
function modulePermission(user,module,write=false){
  if(user.role==='super_admin')return true;
  if(user.role==='hr')return module==='hr'&&(Array.isArray(user.workspace_modules)?user.workspace_modules:PERMISSION_MODULES).includes('hr');
  if(!['admin','editor','viewer'].includes(user.role))return false;
  if(user.role==='viewer'&&write)return false;
  const key=String(module||'').startsWith('team_')?'chatting':module;
  const enabled=Array.isArray(user.workspace_modules)?user.workspace_modules:PERMISSION_MODULES;
  if(!enabled.includes(key))return false;
  const entry=(user.module_permissions||{})[key];
  if(!entry)return false;
  return write?entry.edit===true:entry.view===true;
}
function requireModule(module,write=false){return (req,res,next)=>modulePermission(req.user,module,write)?next():res.status(403).json({error:'This module is not enabled for your studio account.',code:'MODULE_PERMISSION_DENIED'});}
async function workspaceQuota(workspaceId,role){
  const q=await pool.query(`SELECT w.plan_tier,p.employee_limit,p.admin_limit,
    COUNT(*) FILTER(WHERE u.role IN ('hr','editor','viewer'))::int AS employees,
    COUNT(*) FILTER(WHERE u.role='admin' AND u.id<>w.owner_user_id)::int AS admins
    FROM workspaces w JOIN plan_catalog p ON p.plan_key=w.plan_tier
    LEFT JOIN users u ON u.workspace_id=w.id WHERE w.id=$1
    GROUP BY w.id,p.employee_limit,p.admin_limit`,[workspaceId]);
  if(!q.rowCount)return null;
  const x=q.rows[0],limit=role==='admin'?x.admin_limit:x.employee_limit,used=role==='admin'?x.admins:x.employees;
  return {plan_tier:x.plan_tier,limit,used,kind:role==='admin'?'additional administrator':'employee',exceeded:used>=limit};
}
async function audit(userId, action, module=null, recordId=null, details={}) { await pool.query('INSERT INTO audit_logs(user_id,action,module,record_id,details) VALUES($1,$2,$3,$4,$5)', [userId,action,module,recordId,details]); }
const planHasPremiumFeatures = user => ['professional','business'].includes(String(user?.plan_tier||'').toLowerCase());
const featurePermission = (user,feature) => user?.role==='super_admin' || !['admin','editor'].includes(user?.role) || planHasPremiumFeatures(user);
const premiumFeatureDenied = async (req,res,feature) => {
  if(featurePermission(req.user,feature))return false;
  const plans=await pool.query("SELECT plan_key,plan_name,monthly_price,yearly_price,lifetime_price,employee_limit,admin_limit FROM plan_catalog ORDER BY CASE plan_key WHEN 'starter' THEN 1 WHEN 'professional' THEN 2 ELSE 3 END");
  res.status(402).json({error:'This feature requires the Professional or Business plan and Super Admin authorization.',upgrade_required:true,feature,plans:plans.rows,telegram_contact:req.user.telegram_contact||'',quota:{used:0,limit:0,kind:'feature',plan_tier:req.user.plan_tier||'starter'}});
  return true;
};
const safeUser = u => ({ id:u.id, username:u.username, display_name:u.display_name, role:u.role, active:u.active, two_factor_enabled:!!u.totp_enabled, workspace_id:u.workspace_id||null,module_permissions:u.module_permissions||{},feature_permissions:u.module_permissions?._features||{},workspace_modules:PERMISSION_MODULES,plan_tier:u.plan_tier||null,billing_cycle:u.billing_cycle||null,login_expires_at:u.login_expires_at||null,telegram_contact:u.telegram_contact||'' });
function base32Encode(buf){const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let bits=0,value=0,out='';for(const byte of buf){value=(value<<8)|byte;bits+=8;while(bits>=5){out+=alphabet[(value>>>(bits-5))&31];bits-=5;}}if(bits)out+=alphabet[(value<<(5-bits))&31];return out;}
function base32Decode(str){const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';let bits=0,value=0,out=[];for(const c of String(str).replace(/=+$/,'').toUpperCase()){const n=alphabet.indexOf(c);if(n<0)continue;value=(value<<5)|n;bits+=5;if(bits>=8){out.push((value>>>(bits-8))&255);bits-=8;}}return Buffer.from(out);}
function totpCode(secret,at=Date.now()){const key=base32Decode(secret),counter=Math.floor(at/30000),buf=Buffer.alloc(8);buf.writeBigUInt64BE(BigInt(counter));const h=crypto.createHmac('sha1',key).update(buf).digest(),o=h[h.length-1]&15;return String((h.readUInt32BE(o)&0x7fffffff)%1000000).padStart(6,'0');}
function verifyTotp(secret,code){const c=String(code||'').replace(/\s/g,'');if(!/^\d{6}$/.test(c))return false;return [-1,0,1].some(w=>crypto.timingSafeEqual(Buffer.from(totpCode(secret,Date.now()+w*30000)),Buffer.from(c)));}
function newTotpSecret(){return base32Encode(crypto.randomBytes(20));}
function totpUri(secret,user){return `otpauth://totp/${encodeURIComponent('Workforce Account Center:'+user.username)}?secret=${secret}&issuer=${encodeURIComponent('Workforce Account Center')}&algorithm=SHA1&digits=6&period=30`;}


app.get('/api/health', async (_req,res) => { try { await pool.query('SELECT 1'); res.json({ok:true, database:'connected'}); } catch { res.status(503).json({ok:false}); } });
app.get('/api/auth/login-info-token/:token',async(req,res)=>{
  try{
    const payload=jwt.verify(String(req.params.token||''),JWT_SECRET);
    if(payload.purpose!=='account_login_link'||!payload.user_id)throw new Error('Invalid account link');
    const r=await pool.query('SELECT id,username,role,active FROM users WHERE id=$1',[payload.user_id]);
    if(!r.rowCount||!r.rows[0].active)return res.status(404).json({error:'The linked account is unavailable or disabled.'});
    const user=r.rows[0];
    if(user.username!==payload.username)return res.status(401).json({error:'This account link no longer matches the account.'});
    const names={super_admin:'Super Admin Account Center',admin:'Admin Account Center',hr:'HR Account Center',editor:'Editor Account Center',viewer:'Viewer Account Center'};
    res.set('Cache-Control','no-store');
    return res.json({id:user.id,username:user.username,role:user.role,title:names[user.role]||'Workforce Account Center'});
  }catch(error){
    return res.status(401).json({error:'This personal account link is invalid or has expired. Ask the administrator to generate a new link.'});
  }
});
app.get('/api/auth/login-info/:username',async(req,res)=>{
  const r=await pool.query(`SELECT username,role FROM users WHERE lower(username)=lower($1) AND active=TRUE ORDER BY id LIMIT 1`,[String(req.params.username||'').trim()]);
  if(!r.rowCount)return res.status(404).json({error:'Account not found.'});
  const role=r.rows[0].role;
  res.set('Cache-Control','no-store');
  const names={super_admin:'Super Admin Account Center',admin:'Admin Account Center',hr:'HR Account Center',editor:'Editor Account Center',viewer:'Viewer Account Center'};
  res.set('Cache-Control','no-store');
  res.json({role,title:names[role]||'Workforce Account Center'});
});
app.post('/api/auth/login', async (req,res) => {
  try {
    const { username, password } = req.body || {};
    const loginName=String(username||'').trim();
    if (!loginName || !password) return res.status(400).json({error:'Username and password are required.'});
    // V1.7.4's known-working login query: authenticate directly against users.
    const result=await pool.query(
      'SELECT * FROM users WHERE username=$1 AND active=TRUE LIMIT 1',
      [loginName]
    );
    const user=result.rows[0];
    if(!user||!(await bcrypt.compare(String(password),user.password_hash)))
      return res.status(401).json({error:'Invalid username or password.'});
    const requestedKind=String(req.body?.account_kind||'').toLowerCase();
    const allowedLoginRoles={super_admin:['super_admin'],admin:['admin'],editor:['editor'],hr:['hr'],viewer:['viewer'],employee:['hr','editor','viewer']};
    if(requestedKind&&allowedLoginRoles[requestedKind]&&!allowedLoginRoles[requestedKind].includes(user.role))
      return res.status(403).json({error:'This login link is for a different account role.'});
    let studioLoginExpiresAt=null;
    if(user.workspace_id){
      try{
        const studio=await pool.query('SELECT login_expires_at FROM workspaces WHERE id=$1 LIMIT 1',[user.workspace_id]);
        studioLoginExpiresAt=studio.rows[0]?.login_expires_at||null;
      }catch(metadataError){
        console.error('Login workspace metadata lookup failed:',metadataError);
      }
    }
    // Do not reject an expired workspace before issuing a session. The session is
    // restricted by auth middleware to /auth/access-status until Super Admin renews it.
    // This lets an expired Admin / Editor remain connected and recover automatically.
    if(user.totp_enabled){
      const challenge=jwt.sign({id:user.id,username:user.username,role:user.role,purpose:'totp_login',isolated:req.body?.isolated===true},JWT_SECRET,{expiresIn:'5m'});
      return res.json({requires_2fa:true,challenge_token:challenge});
    }
    const token=signToken(user);
    try{await audit(user.id,req.body?.isolated===true?'login_isolated':'login');}
    catch(auditError){console.error('Login audit write failed:',auditError);}
    if(req.body?.isolated===true)return res.json({user:safeUser(user),session_token:token,isolated:true});
    res.cookie('session',token,{httpOnly:true,secure:process.env.NODE_ENV==='production',sameSite:'strict',maxAge:12*60*60*1000});
    return res.json({user:safeUser(user)});
  }catch(error){
    console.error('Authentication login failed:',error);
    return res.status(500).json({error:'Login service error. Check Railway server logs for the authentication error.'});
  }
});
app.post('/api/auth/2fa/login',async(req,res)=>{try{const payload=jwt.verify(String(req.body?.challenge_token||''),JWT_SECRET);if(payload.purpose!=='totp_login')throw new Error('Invalid challenge');const r=await pool.query('SELECT * FROM users WHERE id=$1 AND active=TRUE',[payload.id]);const u=r.rows[0];if(!u||!u.totp_enabled||!u.totp_secret||!verifyTotp(decryptValue(u.totp_secret),req.body?.code))return res.status(401).json({error:'Invalid authenticator code.'});const token=signToken(u);if(payload.isolated===true){try{await audit(u.id,'login_2fa_isolated')}catch(auditError){console.error('2FA login audit write failed:',auditError)}return res.json({user:safeUser(u),session_token:token,isolated:true});}res.cookie('session',token,{httpOnly:true,secure:process.env.NODE_ENV==='production',sameSite:'strict',maxAge:12*60*60*1000});try{await audit(u.id,'login_2fa')}catch(auditError){console.error('2FA login audit write failed:',auditError)}return res.json({user:safeUser(u)});}catch{return res.status(401).json({error:'Authenticator challenge expired or invalid.'});}});
app.post('/api/auth/logout', (req,res) => { if(req.body?.isolated===true)return res.json({ok:true,isolated:true});res.clearCookie('session');res.json({ok:true}); });
app.get('/api/auth/me', auth, async (req,res) => { const r=await pool.query('SELECT * FROM users WHERE id=$1 AND active=TRUE',[req.user.id]); if(!r.rowCount) return res.status(401).json({error:'Account disabled.'}); res.json({user:{...safeUser(r.rows[0]),workspace_modules:req.user.workspace_modules,plan_tier:req.user.plan_tier,billing_cycle:req.user.billing_cycle,login_expires_at:req.user.login_expires_at,telegram_contact:req.user.telegram_contact}}); });
app.get('/api/auth/access-status',auth,async(req,res)=>{
  const fresh=await pool.query('SELECT * FROM users WHERE id=$1 AND active=TRUE LIMIT 1',[req.user.id]);
  if(!fresh.rowCount)return res.status(401).json({error:'Account disabled.'});
  const user={...safeUser(fresh.rows[0]),workspace_modules:req.user.workspace_modules,plan_tier:req.user.plan_tier,billing_cycle:req.user.billing_cycle,login_expires_at:req.user.login_expires_at,telegram_contact:req.user.telegram_contact};
  const expired=req.user.role!=='super_admin'&&!!req.user.login_expires_at&&new Date(req.user.login_expires_at)<=new Date();
  const catalog=await pool.query("SELECT plan_key,plan_name,monthly_price,yearly_price,lifetime_price,employee_limit,admin_limit FROM plan_catalog ORDER BY CASE plan_key WHEN 'starter' THEN 1 WHEN 'professional' THEN 2 ELSE 3 END");
  const plans=catalog.rows;
  res.set('Cache-Control','no-store');
  res.json({user,expired,plans,telegram_contact:req.user.telegram_contact||'',error:expired?'This studio login has expired. Choose an upgrade plan to renew access.':null,code:expired?'STUDIO_EXPIRED':null,quota:expired?{used:0,limit:0,kind:'account',plan_tier:req.user.plan_tier}:null});
});
app.get('/api/auth/2fa/status',auth,async(req,res)=>{const r=await pool.query('SELECT totp_enabled FROM users WHERE id=$1',[req.user.id]);res.json({enabled:!!r.rows[0]?.totp_enabled});});
app.post('/api/auth/2fa/setup',auth,async(req,res)=>{if(await premiumFeatureDenied(req,res,'two_factor'))return;const r=await pool.query('SELECT username FROM users WHERE id=$1',[req.user.id]);if(!r.rowCount)return res.status(404).json({error:'User not found.'});const secret=newTotpSecret(),otpauth_url=totpUri(secret,r.rows[0]);await pool.query('UPDATE users SET totp_pending_secret=$1 WHERE id=$2',[encryptValue(secret),req.user.id]);const qr_data_url=await QRCode.toDataURL(otpauth_url,{errorCorrectionLevel:'M',width:260,margin:2});res.json({secret,otpauth_url,qr_data_url});});
app.post('/api/auth/2fa/enable',auth,async(req,res)=>{if(await premiumFeatureDenied(req,res,'two_factor'))return;const r=await pool.query('SELECT totp_pending_secret FROM users WHERE id=$1',[req.user.id]);const secret=r.rows[0]?.totp_pending_secret?decryptValue(r.rows[0].totp_pending_secret):'';if(!secret||!verifyTotp(secret,req.body?.code))return res.status(400).json({error:'Authenticator code is invalid. Check your device time and try again.'});await pool.query('UPDATE users SET totp_secret=totp_pending_secret,totp_pending_secret=NULL,totp_enabled=TRUE,updated_at=NOW() WHERE id=$1',[req.user.id]);await audit(req.user.id,'2fa_enabled');res.json({ok:true});});
app.delete('/api/auth/2fa',auth,async(req,res)=>{if(await premiumFeatureDenied(req,res,'two_factor'))return;const r=await pool.query('SELECT password_hash,totp_secret,totp_enabled FROM users WHERE id=$1',[req.user.id]);if(!r.rows[0]?.totp_enabled)return res.status(400).json({error:'Two-factor authentication is not enabled.'});if(!await bcrypt.compare(String(req.body?.password||''),r.rows[0].password_hash))return res.status(401).json({error:'Current password is incorrect.'});if(!verifyTotp(decryptValue(r.rows[0].totp_secret),req.body?.code))return res.status(401).json({error:'Authenticator code is incorrect.'});await pool.query('UPDATE users SET totp_secret=NULL,totp_pending_secret=NULL,totp_enabled=FALSE WHERE id=$1',[req.user.id]);await audit(req.user.id,'2fa_disabled');res.json({ok:true});});
app.patch('/api/users/:id/password',auth,async(req,res)=>{const id=Number(req.params.id);if(id!==Number(req.user.id)&&req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can change another user password.'});const current=String(req.body?.current_password||''),next=String(req.body?.new_password||'');if(next.length<12)return res.status(400).json({error:'New password must be at least 12 characters.'});const r=await pool.query('SELECT password_hash FROM users WHERE id=$1',[id]);if(!r.rowCount)return res.status(404).json({error:'User not found.'});if(id===Number(req.user.id)&&!await bcrypt.compare(current,r.rows[0].password_hash))return res.status(401).json({error:'Current password is incorrect.'});await pool.query('UPDATE users SET password_hash=$1,updated_at=NOW() WHERE id=$2',[await bcrypt.hash(next,12),id]);await audit(req.user.id,'password_changed',null,null,{target_user_id:id});res.json({ok:true});});
async function canManageEmployeeTwoFactor(req,target){
  if(!target)return false;
  if(req.user.role==='super_admin')return true;
  return req.user.role==='admin'
    && Number(req.user.workspace_id)===Number(target.workspace_id)
    && !['admin','super_admin'].includes(String(target.role||''))
    && modulePermission(req.user,'users',true)
    && featurePermission(req.user,'two_factor');
}
app.post('/api/users/:id/2fa/setup',auth,async(req,res)=>{
  const target=await pool.query('SELECT id,username,role,workspace_id,totp_enabled FROM users WHERE id=$1',[req.params.id]);
  if(!target.rowCount)return res.status(404).json({error:'User not found.'});
  if(!await canManageEmployeeTwoFactor(req,target.rows[0]))return res.status(403).json({error:'You can manage 2FA only for employees in your own workspace when the Professional/Business 2FA feature is enabled.'});
  if(target.rows[0].totp_enabled)return res.status(409).json({error:'This user already has 2FA enabled. Reset the existing binding first.'});
  const secret=newTotpSecret(),otpauth_url=totpUri(secret,target.rows[0]);
  await pool.query('UPDATE users SET totp_pending_secret=$1,updated_at=NOW() WHERE id=$2',[encryptValue(secret),req.params.id]);
  const qr_data_url=await QRCode.toDataURL(otpauth_url,{errorCorrectionLevel:'M',width:280,margin:2});
  await audit(req.user.id,'2fa_admin_setup_started',null,null,{target_user_id:Number(req.params.id)});
  res.json({secret,otpauth_url,qr_data_url});
});
app.post('/api/users/:id/2fa/enable',auth,async(req,res)=>{
  const target=await pool.query('SELECT username,role,workspace_id,totp_pending_secret FROM users WHERE id=$1',[req.params.id]);
  if(!target.rowCount)return res.status(404).json({error:'User not found.'});
  if(!await canManageEmployeeTwoFactor(req,target.rows[0]))return res.status(403).json({error:'You cannot verify 2FA for this account.'});
  const secret=target.rows[0].totp_pending_secret?decryptValue(target.rows[0].totp_pending_secret):'';
  if(!secret||!verifyTotp(secret,req.body?.code))return res.status(400).json({error:'Authenticator code is invalid. Check the employee device time and try again.'});
  await pool.query('UPDATE users SET totp_secret=totp_pending_secret,totp_pending_secret=NULL,totp_enabled=TRUE,updated_at=NOW() WHERE id=$1',[req.params.id]);
  await audit(req.user.id,'2fa_admin_enabled',null,null,{target_user_id:Number(req.params.id)});
  res.json({ok:true});
});
app.patch('/api/users/:id/2fa/reset',auth,async(req,res)=>{
  const target=await pool.query('SELECT id,role,workspace_id FROM users WHERE id=$1',[req.params.id]);
  if(!target.rowCount)return res.status(404).json({error:'User not found.'});
  if(!await canManageEmployeeTwoFactor(req,target.rows[0]))return res.status(403).json({error:'You cannot reset 2FA for this account.'});
  await pool.query('UPDATE users SET totp_secret=NULL,totp_pending_secret=NULL,totp_enabled=FALSE,updated_at=NOW() WHERE id=$1',[req.params.id]);
  await audit(req.user.id,'2fa_admin_reset',null,null,{target_user_id:Number(req.params.id)});
  res.json({ok:true});
});
function cleanPermissions(input,allowed){
  const out={};
  const source=input&&typeof input==='object'?input:{};
  for(const key of allowed){
    const raw=source[key];
    if(raw&&typeof raw==='object'){
      const edit=raw.edit===true;
      const view=raw.view===true||edit;
      if(view)out[key]={view:true,edit};
    }
  }
  return out;
}
app.get('/api/plans',auth,async(req,res)=>{
  if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can manage plan pricing.'});
  const r=await pool.query("SELECT plan_key,plan_name,monthly_price,yearly_price,lifetime_price,employee_limit,admin_limit FROM plan_catalog ORDER BY CASE plan_key WHEN 'starter' THEN 1 WHEN 'professional' THEN 2 ELSE 3 END");
  res.json({plans:r.rows});
});
app.patch('/api/plans',auth,async(req,res)=>{
  if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can update plan pricing.'});
  const plans=Array.isArray(req.body?.plans)?req.body.plans:[];
  if(plans.length!==3)return res.status(400).json({error:'Exactly three plan levels are required.'});
  for(const p of plans){
    if(!['starter','professional','business'].includes(p.plan_key))return res.status(400).json({error:'Invalid plan level.'});
    const nums=['monthly_price','yearly_price','lifetime_price','employee_limit','admin_limit'].map(k=>Number(p[k]));
    if(nums.some(n=>!Number.isFinite(n)||n<0)||!Number.isInteger(nums[3])||!Number.isInteger(nums[4])||nums[3]<1||nums[4]<1)
      return res.status(400).json({error:'Plan prices and account limits must be valid non-negative values; account limits must be positive integers.'});
  }
  for(const p of plans)await pool.query(`UPDATE plan_catalog SET monthly_price=$1,yearly_price=$2,lifetime_price=$3,employee_limit=$4,admin_limit=$5,updated_at=NOW() WHERE plan_key=$6`,
    [Number(p.monthly_price),Number(p.yearly_price),Number(p.lifetime_price),Number(p.employee_limit),Number(p.admin_limit),p.plan_key]);
  const r=await pool.query("SELECT plan_key,plan_name,monthly_price,yearly_price,lifetime_price,employee_limit,admin_limit FROM plan_catalog ORDER BY CASE plan_key WHEN 'starter' THEN 1 WHEN 'professional' THEN 2 ELSE 3 END");
  await audit(req.user.id,'plan_catalog_updated','studios',null,{});
  res.json({plans:r.rows});
});
app.get('/api/studios',auth,async(req,res)=>{
  if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can manage studios.'});
  const [w,p,a]=await Promise.all([
    pool.query(`SELECT w.*,u.username AS admin_username,u.display_name AS admin_name,
      p.employee_limit,p.admin_limit,p.monthly_price,p.yearly_price,p.lifetime_price,
      (SELECT COUNT(*)::int FROM users x WHERE x.workspace_id=w.id AND x.role IN ('hr','editor','viewer')) AS employee_count,
      (SELECT COUNT(*)::int FROM users x WHERE x.workspace_id=w.id AND x.role='admin' AND x.id<>w.owner_user_id) AS admin_count
      FROM workspaces w JOIN users u ON u.id=w.owner_user_id JOIN plan_catalog p ON p.plan_key=w.plan_tier ORDER BY w.created_at DESC`),
    pool.query("SELECT plan_key,plan_name,monthly_price,yearly_price,lifetime_price,employee_limit,admin_limit FROM plan_catalog ORDER BY CASE plan_key WHEN 'starter' THEN 1 WHEN 'professional' THEN 2 ELSE 3 END"),
    pool.query(`SELECT u.id,u.username,u.display_name,u.role,u.workspace_id,u.module_permissions,w.name AS studio_name,w.enabled_modules AS workspace_modules
      FROM users u LEFT JOIN workspaces w ON w.id=u.workspace_id
      WHERE u.workspace_id IS NOT NULL AND u.role<>'super_admin' AND u.active=TRUE
      ORDER BY CASE u.role WHEN 'admin' THEN 1 WHEN 'editor' THEN 2 WHEN 'hr' THEN 3 WHEN 'viewer' THEN 4 ELSE 5 END,u.display_name,u.username`)
  ]);
  res.json({studios:w.rows,plans:p.rows,modules:PERMISSION_MODULES,accounts:a.rows});
});
app.patch('/api/studios/:id',auth,async(req,res)=>{
  if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can update studio settings.'});
  const id=Number(req.params.id),body=req.body||{};
  const current=await pool.query('SELECT * FROM workspaces WHERE id=$1',[id]);
  if(!current.rowCount)return res.status(404).json({error:'Studio not found.'});
  const tier=['starter','professional','business'].includes(body.plan_tier)?body.plan_tier:current.rows[0].plan_tier;
  const cycle=['monthly','yearly','lifetime'].includes(body.billing_cycle)?body.billing_cycle:current.rows[0].billing_cycle;
  let expires=current.rows[0].login_expires_at;
  const valid=String(body.validity||'');
  const durations={'10s':10000,'1d':86400000,'7d':604800000,'1m':2592000000,'3m':7776000000,'6m':15552000000,'1y':31536000000,'lifetime':null};
  if(Object.prototype.hasOwnProperty.call(durations,valid))expires=durations[valid]===null?null:new Date(Date.now()+durations[valid]);
  else if(body.login_expires_at!==undefined){expires=body.login_expires_at?new Date(body.login_expires_at):null;if(expires&&Number.isNaN(expires.getTime()))return res.status(400).json({error:'Invalid administrator login expiry date.'});}
  const modules=Array.isArray(body.enabled_modules)?[...new Set(body.enabled_modules.map(String).filter(x=>PERMISSION_MODULES.includes(x)))]:current.rows[0].enabled_modules;
  const name=String(body.name||current.rows[0].name).trim().slice(0,120)||'Workforce Studio';
  const telegram=String(body.telegram_contact??current.rows[0].telegram_contact??'').trim().slice(0,160);
  const r=await pool.query(`UPDATE workspaces SET name=$1,plan_tier=$2,billing_cycle=$3,login_expires_at=$4,telegram_contact=$5,enabled_modules=$6::jsonb,updated_at=NOW() WHERE id=$7 RETURNING *`,
    [name,tier,cycle,expires,telegram,JSON.stringify(modules),id]);
  await audit(req.user.id,'studio_settings_updated','studios',id,{plan_tier:tier,billing_cycle:cycle,login_expires_at:expires,enabled_modules:modules});
  res.json({studio:r.rows[0]});
});
app.get('/api/studio/limits',auth,async(req,res)=>{
  if(!req.user.workspace_id)return res.json({workspace:null,plans:[]});
  const [w,p]=await Promise.all([
    pool.query(`SELECT w.id,w.name,w.plan_tier,w.billing_cycle,w.login_expires_at,w.telegram_contact,
      c.employee_limit,c.admin_limit,c.monthly_price,c.yearly_price,c.lifetime_price,
      (SELECT COUNT(*)::int FROM users u WHERE u.workspace_id=w.id AND u.role IN ('hr','editor','viewer')) AS employee_count,
      (SELECT COUNT(*)::int FROM users u WHERE u.workspace_id=w.id AND u.role='admin' AND u.id<>w.owner_user_id) AS admin_count
      FROM workspaces w JOIN plan_catalog c ON c.plan_key=w.plan_tier WHERE w.id=$1`,[req.user.workspace_id]),
    pool.query("SELECT plan_key,plan_name,monthly_price,yearly_price,lifetime_price,employee_limit,admin_limit FROM plan_catalog ORDER BY CASE plan_key WHEN 'starter' THEN 1 WHEN 'professional' THEN 2 ELSE 3 END")
  ]);
  res.json({workspace:w.rows[0]||null,plans:p.rows});
});
app.post('/api/users', auth, requireAdmin, requireModule('users',true), async (req,res) => {
  const {username,display_name,password,role='hr'}=req.body||{};
  if(!username||!display_name||!password||password.length<12) return res.status(400).json({error:'Username, display name and a password of at least 12 characters are required.'});
  if(!['admin','editor','viewer','hr'].includes(role)) return res.status(400).json({error:'Invalid role.'});
  if(req.user.role!=='super_admin'&&!req.user.workspace_id)return res.status(403).json({error:'Your account is not assigned to a studio.'});
  let workspaceId=req.user.workspace_id||null;
  if(req.user.role==='super_admin'&&role!=='admin'){
    workspaceId=req.body?.workspace_id?Number(req.body.workspace_id):null;
    if(!Number.isSafeInteger(workspaceId)||workspaceId<1)return res.status(400).json({error:'Select the administrator workspace this employee belongs to.'});
    const selectedWorkspace=await pool.query('SELECT id,enabled_modules FROM workspaces WHERE id=$1 LIMIT 1',[workspaceId]);
    if(!selectedWorkspace.rowCount)return res.status(404).json({error:'The selected administrator workspace was not found.'});
  }
  if(req.user.role!=='super_admin'){
    const quota=await workspaceQuota(workspaceId,role);
    if(!quota||quota.exceeded){
      const plans=await pool.query("SELECT plan_key,plan_name,monthly_price,yearly_price,lifetime_price,employee_limit,admin_limit FROM plan_catalog ORDER BY CASE plan_key WHEN 'starter' THEN 1 WHEN 'professional' THEN 2 ELSE 3 END");
      return res.status(402).json({error:`Your ${quota?.plan_tier||'current'} plan allows ${quota?.limit??0} ${quota?.kind||'accounts'} accounts. Upgrade your plan to create more.`,upgrade_required:true,quota,plans:plans.rows,telegram_contact:req.user.telegram_contact||''});
    }
  }
  let available;
  if(req.user.role==='super_admin'){
    if(role==='admin')available=PERMISSION_MODULES;
    else if(workspaceId){
      const selected=await pool.query('SELECT enabled_modules FROM workspaces WHERE id=$1',[workspaceId]);
      available=Array.isArray(selected.rows[0]?.enabled_modules)?selected.rows[0].enabled_modules:PERMISSION_MODULES;
    }else available=PERMISSION_MODULES;
  }else available=(req.user.workspace_modules||[]).filter(k=>modulePermission(req.user,k,false));
  if(role==='hr'&&!available.includes('hr'))return res.status(403).json({error:'HR Management is not enabled for this studio.'});
  const permissions=cleanPermissions(req.body?.module_permissions,available);
  if(role==='viewer')for(const key of Object.keys(permissions))permissions[key].edit=false;
  if(req.user.role==='admin'){
    for(const key of Object.keys(permissions)){
      if(req.user.module_permissions?.[key]?.edit!==true)permissions[key].edit=false;
      if(!permissions[key].edit&&permissions[key].view!==true)delete permissions[key];
    }
  }
  if(req.user.role==='super_admin'&&['admin','editor','viewer'].includes(role)&&!Object.keys(permissions).length)
    return res.status(400).json({error:'Select at least one module permission for this account.'});
  if(req.user.role==='admin'&&['admin','editor','viewer'].includes(role)&&!Object.keys(permissions).length)
    return res.status(400).json({error:'Select at least one module permission for this account.'});
  const client=await pool.connect();
  try {
    await client.query('BEGIN');
    const hash=await bcrypt.hash(password,12);
    const r=await client.query(`INSERT INTO users(username,display_name,password_hash,role,workspace_id,module_permissions)
      VALUES($1,$2,$3,$4,$5,$6::jsonb) RETURNING id,username,display_name,role,active,workspace_id,module_permissions`,
      [String(username).trim(),String(display_name).trim(),hash,role,workspaceId,JSON.stringify(permissions)]);
    if(role==='admin'&&req.user.role==='super_admin'){
      const selected=Object.keys(permissions);
      const ws=await client.query(`INSERT INTO workspaces(owner_user_id,name,enabled_modules) VALUES($1,$2,$3::jsonb) RETURNING id`,
        [r.rows[0].id,`${String(display_name).trim()} Studio`,JSON.stringify(selected)]);
      workspaceId=ws.rows[0].id;
      await client.query('UPDATE users SET workspace_id=$1 WHERE id=$2',[workspaceId,r.rows[0].id]);
    }
    await client.query('INSERT INTO audit_logs(user_id,action,module,record_id,details) VALUES($1,$2,$3,$4,$5)',
      [req.user.id,'user_created',null,null,{username,role,workspace_id:workspaceId}]);
    await client.query('COMMIT');
    res.status(201).json({user:{...r.rows[0],workspace_id:workspaceId}});
  } catch(e) {
    await client.query('ROLLBACK').catch(()=>{});
    if(e.code==='23505') return res.status(409).json({error:'Username already exists.'});
    throw e;
  } finally { client.release(); }
});
app.get('/api/users', auth, requireModule('users',false), async (req,res)=>{
  const where=req.user.role==='super_admin'?'':' WHERE workspace_id=$1';
  const args=req.user.role==='super_admin'?[]:[req.user.workspace_id];
  const r=await pool.query(`SELECT u.id,u.username,u.display_name,u.role,u.active,u.totp_enabled AS two_factor_enabled,u.created_at,u.workspace_id,u.module_permissions,w.enabled_modules AS workspace_modules
    FROM users u LEFT JOIN workspaces w ON w.id=u.workspace_id${where?' WHERE u.workspace_id=$1':''} ORDER BY u.created_at DESC`,args);
  res.json({users:r.rows});
});
app.post('/api/users/:id/login-link',auth,requireModule('users',true),async(req,res)=>{
  if(!['super_admin','admin'].includes(req.user.role))return res.status(403).json({error:'Administrator permission required.'});
  const r=await pool.query('SELECT id,username,display_name,role,active,workspace_id FROM users WHERE id=$1',[req.params.id]);
  if(!r.rowCount)return res.status(404).json({error:'User not found.'});
  const target=r.rows[0];
  if(req.user.role!=='super_admin'&&Number(target.workspace_id)!==Number(req.user.workspace_id))return res.status(403).json({error:'You cannot generate a login link outside your studio.'});
  if(target.role==='super_admin'||(req.user.role!=='super_admin'&&target.role==='admin'))return res.status(403).json({error:'You cannot generate a login link for this administrator account.'});
  if(!target.active)return res.status(400).json({error:'This account is disabled. Enable it before generating a login link.'});
  // Each account receives its own readable URL. The unique username resolves to
  // exactly one account; sign-in still requires that account's password and 2FA.
  const baseUrl=`https://${req.get('host')}`.replace(/\/+$/,'');
  const linkType=({admin:'admin-login',editor:'editor-login',hr:'hr-login',viewer:'viewer-login'})[target.role]||'employee-login';
  const url=`${baseUrl}/${linkType}/${encodeURIComponent(String(target.username).trim())}`;
  try{await audit(req.user.id,'user_login_link_generated',null,null,{target_user_id:target.id});}
  catch(auditError){console.error('Login link audit write failed:',auditError);}
  res.set('Cache-Control','no-store');
  res.json({url,username:target.username,display_name:target.display_name,role:target.role,user_id:target.id});
});
app.delete('/api/users/:id',auth,requireAdmin,requireModule('users',true),async(req,res)=>{
  const id=Number(req.params.id);
  if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:'Invalid account ID.'});
  const targetResult=await pool.query('SELECT id,username,display_name,role,workspace_id FROM users WHERE id=$1',[id]);
  if(!targetResult.rowCount)return res.status(404).json({error:'Account not found.'});
  const target=targetResult.rows[0];
  if(target.role==='super_admin')return res.status(403).json({error:'Super Admin accounts are protected.'});
  if(req.user.role!=='super_admin'&&(target.role==='admin'||Number(target.workspace_id)!==Number(req.user.workspace_id)))
    return res.status(403).json({error:'You can only delete employee accounts in your own workspace.'});
  if(target.role==='admin'){
    const members=await pool.query('SELECT COUNT(*)::int AS count FROM users WHERE workspace_id=$1 AND id<>$2',[target.workspace_id,id]);
    if(Number(members.rows[0]?.count||0)>0)return res.status(409).json({error:'This administrator still has employee accounts. Reassign or delete those accounts before deleting the studio administrator.'});
  }
  const client=await pool.connect();
  try{
    await client.query('BEGIN');
    await client.query('INSERT INTO audit_logs(user_id,action,module,record_id,details) VALUES($1,$2,$3,$4,$5)',
      [req.user.id,'user_deleted',null,null,{target_user_id:id,username:target.username,role:target.role}]);
    await client.query('DELETE FROM users WHERE id=$1',[id]);
    await client.query('COMMIT');
    return res.json({ok:true,deleted_user_id:id});
  }catch(error){await client.query('ROLLBACK').catch(()=>{});throw error;}
  finally{client.release();}
});
app.patch('/api/users/:id', auth, requireAdmin, requireModule('users',true), async (req,res)=>{
  const {active,role,display_name,password,module_permissions}=req.body||{};
  const target=await pool.query('SELECT * FROM users WHERE id=$1',[req.params.id]);
  if(!target.rowCount)return res.status(404).json({error:'User not found.'});
  const existing=target.rows[0];
  if(req.user.role!=='super_admin'&&(existing.role==='super_admin'||Number(existing.workspace_id)!==Number(req.user.workspace_id)))
    return res.status(403).json({error:'You cannot modify an account outside your studio.'});
  if(existing.role==='super_admin'&&active===false)return res.status(400).json({error:'Super Admin cannot be disabled here.'});
  const fields=[],vals=[];const add=(k,v)=>{vals.push(v);fields.push(`${k}=$${vals.length}`)};
  if(typeof active==='boolean')add('active',active);
  if(display_name)add('display_name',String(display_name).slice(0,120));
  if(role&&['admin','editor','viewer','hr'].includes(role)){
    if(req.user.role!=='super_admin'&&role==='admin'&&existing.role!=='admin')return res.status(403).json({error:'Only Super Admin can change an account to administrator.'});
    add('role',role);
  }
  if(password){if(password.length<12)return res.status(400).json({error:'Password must be at least 12 characters.'});add('password_hash',await bcrypt.hash(password,12));}
  if(module_permissions!==undefined){
    const allowed=req.user.role==='super_admin'?PERMISSION_MODULES:(req.user.workspace_modules||[]).filter(k=>modulePermission(req.user,k,false));
    const perms=cleanPermissions(module_permissions,allowed);
    if(req.user.role==='admin')for(const key of Object.keys(perms))if(req.user.module_permissions?.[key]?.edit!==true)perms[key].edit=false;
    if(existing.role==='viewer')for(const key of Object.keys(perms))perms[key].edit=false;
    const submittedFeatures=module_permissions?._features||{};
    const priorFeatures=existing.module_permissions?._features||{};
    const features={
      import_export:req.user.role==='super_admin'?submittedFeatures.import_export===true:priorFeatures.import_export===true,
      two_factor:req.user.role==='super_admin'?submittedFeatures.two_factor===true:priorFeatures.two_factor===true
    };
    perms._features=features;
    if(!Object.keys(perms).some(k=>k!=='_features'))return res.status(400).json({error:'Select at least one module permission.'});
    add('module_permissions',JSON.stringify(perms));
  }
  if(!fields.length)return res.status(400).json({error:'No valid changes.'});
  vals.push(req.params.id);
  const r=await pool.query(`UPDATE users SET ${fields.join(',')},updated_at=NOW() WHERE id=$${vals.length} RETURNING id,username,display_name,role,active,workspace_id,module_permissions`,vals);
  await audit(req.user.id,'user_updated',null,null,{target_user_id:Number(req.params.id)});
  res.json({user:r.rows[0]});
});

// Standard module access. Super Admin bypasses the workspace permission matrix.
function canAccessModule(user,module,write=false){return modulePermission(user,module,write);}

// Parse CSV/XLS/XLSX uploads in memory. No files are persisted on Railway.
app.post('/api/import/parse/:module', auth, express.raw({type:'application/octet-stream',limit:'15mb'}), async (req,res)=>{
  const m=req.params.module;
  if(await premiumFeatureDenied(req,res,'import_export'))return;
  if(!(MODULES.includes(m)||await isTeamModule(m))) return res.status(404).json({error:'Unknown module.'});
  if(!canAccessModule(req.user,m,true)) return res.status(403).json({error:'No import permission.'});
  if(!Buffer.isBuffer(req.body)||!req.body.length) return res.status(400).json({error:'Please select a non-empty CSV or Excel file.'});
  try {
    let book;
    if((req.body.length>=2&&req.body[0]===0x50&&req.body[1]===0x4b)||(req.body.length>=8&&req.body.subarray(0,8).equals(Buffer.from([0xD0,0xCF,0x11,0xE0,0xA1,0xB1,0x1A,0xE1])))){book=XLSX.read(req.body,{type:'buffer',cellDates:true,raw:false,dateNF:'yyyy-mm-dd'});}
    else {
      let csvText;
      if(req.body.length>=2&&req.body[0]===0xff&&req.body[1]===0xfe) csvText=new TextDecoder('utf-16le').decode(req.body);
      else if(req.body.length>=2&&req.body[0]===0xfe&&req.body[1]===0xff) csvText=new TextDecoder('utf-16be').decode(req.body);
      else { try { csvText=new TextDecoder('utf-8',{fatal:true}).decode(req.body).replace(/^\uFEFF/,''); }
      catch { try { csvText=new TextDecoder('gb18030',{fatal:true}).decode(req.body); } catch { csvText=new TextDecoder('windows-1252').decode(req.body); } } }
      book=XLSX.read(csvText,{type:'string',codepage:65001,cellDates:true,raw:false,dateNF:'yyyy-mm-dd'});
    }
    const sheet=book.Sheets[book.SheetNames[0]];
    if(!sheet) return res.status(400).json({error:'The selected workbook has no worksheet.'});
    const rows=XLSX.utils.sheet_to_json(sheet,{header:1,defval:'',raw:false,blankrows:false,dateNF:'yyyy-mm-dd'});
    if(!rows||rows.length<2) return res.status(400).json({error:'The file must contain a header row and at least one data row.'});
    res.json({rows});
  } catch(e) { res.status(400).json({error:'Unable to read this file. Please use a valid CSV, XLS or XLSX workbook.'}); }
});
app.get('/api/records/:module', auth, async (req,res)=>{ const m=req.params.module;if(!(MODULES.includes(m)||await isTeamModule(m)))return res.status(404).json({error:'Unknown module.'});if(!canAccessModule(req.user,m,false))return res.status(403).json({error:'No access.'}); let sql='SELECT r.*,u.display_name AS owner_name FROM records r LEFT JOIN users u ON u.id=r.owner_user_id WHERE r.module=$1';const args=[m]; if(m==='hr' && req.user.role==='hr'){sql+=' AND r.owner_user_id=$2';args.push(req.user.id);} sql+=' ORDER BY r.created_at ASC, r.id ASC';const r=await pool.query(sql,args);res.json({records:r.rows.map(x=>publicRecord(x,'hr'))}); });
app.post('/api/records/:module', auth, async (req,res)=>{const m=req.params.module;if(!(MODULES.includes(m)||await isTeamModule(m)))return res.status(404).json({error:'Unknown module.'});if(!canAccessModule(req.user,m,true))return res.status(403).json({error:'No edit permission.'});const data={...(req.body?.data||{})};if(data.platform_nickname)data.platform_nickname=canonicalPlatformValue(data.platform_nickname);const owner=m==='hr'&&req.user.role==='hr'?req.user.id:(req.body?.owner_user_id||null);if(m==='hr'&&req.user.role==='hr'&&req.body?.owner_user_id&&Number(req.body.owner_user_id)!==Number(req.user.id))return res.status(403).json({error:'HR can only create records under their own profile.'});const title=String(req.body?.title||data.nickname||data.name||data.username||'Untitled').slice(0,240);const r=await pool.query('INSERT INTO records(module,owner_user_id,title,data,created_by,updated_by) VALUES($1,$2,$3,$4,$5,$5) RETURNING *',[m,owner,title,protectData(data),req.user.id]);await audit(req.user.id,'record_created',m,r.rows[0].id);res.status(201).json({record:publicRecord(r.rows[0],req.user?.role||'hr')});});
app.patch('/api/records/:module/:id', auth, async (req,res)=>{const m=req.params.module;if(!(MODULES.includes(m)||await isTeamModule(m))||!canAccessModule(req.user,m,true))return res.status(403).json({error:'No edit permission.'});const existing=await pool.query('SELECT * FROM records WHERE id=$1 AND module=$2',[req.params.id,m]);if(!existing.rowCount)return res.status(404).json({error:'Record not found.'});if(m==='hr'&&req.user.role==='hr'&&Number(existing.rows[0].owner_user_id)!==Number(req.user.id))return res.status(404).json({error:'Record not found.'});const data=req.body?.data;if(!data||typeof data!=='object')return res.status(400).json({error:'Record data is required.'});const title=String(req.body?.title||data.nickname||data.name||existing.rows[0].title).slice(0,240);const merged={...(existing.rows[0].data||{}),...data};if(merged.platform_nickname)merged.platform_nickname=canonicalPlatformValue(merged.platform_nickname); for(const [k,v] of Object.entries(merged)){if(SECRET_KEYS.test(k)&&(!v||String(v).includes('protected'))) merged[k]=(existing.rows[0].data||{})[k]||'';} const setOwner=m==='hr'&&['super_admin','admin'].includes(req.user.role)&&Object.prototype.hasOwnProperty.call(req.body||{},'owner_user_id');let ownerId=existing.rows[0].owner_user_id;if(setOwner){ownerId=req.body.owner_user_id?Number(req.body.owner_user_id):null;if(ownerId){const owner=await pool.query("SELECT id FROM users WHERE id=$1 AND role='hr'",[ownerId]);if(!owner.rowCount)return res.status(400).json({error:'Select a valid HR owner.'});}}const r=await pool.query('UPDATE records SET title=$1,data=$2,owner_user_id=$3,updated_by=$4,updated_at=NOW() WHERE id=$5 RETURNING *',[title,protectData(merged),ownerId,req.user.id,req.params.id]);await audit(req.user.id,'record_updated',m,Number(req.params.id));res.json({record:publicRecord(r.rows[0],req.user?.role||'hr')});});
app.delete('/api/records/:module/:id', auth, async (req,res)=>{const m=req.params.module;if(!(MODULES.includes(m)||await isTeamModule(m))||!['super_admin','admin'].includes(req.user.role))return res.status(403).json({error:'Administrator permission required.'});const r=await pool.query('DELETE FROM records WHERE id=$1 AND module=$2 RETURNING id',[req.params.id,m]);if(!r.rowCount)return res.status(404).json({error:'Record not found.'});await audit(req.user.id,'record_deleted',m,Number(req.params.id));res.json({ok:true});});

// HR share links: only Super Admin can issue/revoke; link token is stored hashed, and HR can only touch records owned by its owner.
app.post('/api/hr/shares',auth,async(req,res)=>{if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can create HR share links.'});const {owner_user_id,owner_record_id,expires_at,label='HR share'}=req.body||{};let userId=owner_user_id||null,recordId=owner_record_id||null;if(recordId){const rec=await pool.query("SELECT id FROM records WHERE id=$1 AND module='hr'",[recordId]);if(!rec.rowCount)return res.status(400).json({error:'Select a valid HR employee record.'});}else{const u=await pool.query("SELECT id FROM users WHERE id=$1 AND role='hr'",[userId]);if(!u.rowCount)return res.status(400).json({error:'Select a valid HR employee or HR profile.'});}let expiry=null;if(expires_at){expiry=new Date(expires_at);if(Number.isNaN(expiry.getTime())||expiry<=new Date())return res.status(400).json({error:'Expiry must be a future date.'});}const token=crypto.randomBytes(32).toString('base64url');const hash=crypto.createHash('sha256').update(token).digest('hex');const r=await pool.query('INSERT INTO share_links(owner_user_id,owner_record_id,token_hash,token_encrypted,label,expires_at,created_by) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,owner_user_id,owner_record_id,label,expires_at,created_at',[userId,recordId,hash,encryptValue(token),label,expiry,req.user.id]);await audit(req.user.id,'hr_share_created','hr',recordId?Number(recordId):null,{share_id:r.rows[0].id,owner_user_id:userId,owner_record_id:recordId});res.status(201).json({share:r.rows[0],url:`${process.env.APP_BASE_URL||`${req.protocol}://${req.get('host')}`}/hr-share/${token}`});});
app.get('/api/hr/shares',auth,async(req,res)=>{if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can manage share links.'});const r=await pool.query(`SELECT s.id,s.owner_user_id,s.owner_record_id,s.label,s.expires_at,s.revoked_at,s.disabled_at,s.created_at,s.last_used_at,s.token_encrypted,COALESCE(u.display_name,rec.data->>'nickname',rec.data->>'name',rec.title) AS hr_name FROM share_links s LEFT JOIN users u ON u.id=s.owner_user_id LEFT JOIN records rec ON rec.id=s.owner_record_id ORDER BY s.created_at DESC`);res.json({shares:r.rows.map(x=>({...x,url:x.token_encrypted?`${process.env.APP_BASE_URL||`${req.protocol}://${req.get('host')}`}/hr-share/${decryptValue(x.token_encrypted)}`:null}))});});

app.post('/api/hr/shares/:id/link',auth,async(req,res)=>{
  if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can retrieve HR share links.'});
  const current=await pool.query('SELECT id,token_encrypted,token_hash,expires_at,revoked_at,disabled_at FROM share_links WHERE id=$1',[req.params.id]);
  if(!current.rowCount)return res.status(404).json({error:'Share link not found.'});
  const row=current.rows[0];
  if(row.revoked_at)return res.status(409).json({error:'This share link was deleted or revoked. Create a new share link instead.'});
  if(row.expires_at&&new Date(row.expires_at)<=new Date())return res.status(409).json({error:'This share link has expired. Create a new share link instead.'});
  let token=row.token_encrypted?decryptValue(row.token_encrypted):null;
  if(!token){
    token=crypto.randomBytes(32).toString('base64url');
    const hash=crypto.createHash('sha256').update(token).digest('hex');
    await pool.query('UPDATE share_links SET token_hash=$1,token_encrypted=$2 WHERE id=$3',[hash,encryptValue(token),req.params.id]);
    await audit(req.user.id,'hr_share_link_reissued','hr',null,{share_id:Number(req.params.id)});
  }
  const url=`${process.env.APP_BASE_URL||`${req.protocol}://${req.get('host')}`}/hr-share/${token}`;
  res.json({url});
});
app.post('/api/hr/shares/:id/revoke',auth,async(req,res)=>{if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can revoke share links.'});const r=await pool.query('UPDATE share_links SET revoked_at=NOW() WHERE id=$1 AND revoked_at IS NULL RETURNING id',[req.params.id]);if(!r.rowCount)return res.status(404).json({error:'Active share link not found.'});await audit(req.user.id,'hr_share_revoked','hr',null,{share_id:Number(req.params.id)});res.json({ok:true});}); 
app.patch('/api/hr/shares/:id/status',auth,async(req,res)=>{if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can change HR link status.'});const active=req.body?.active===true;if(active){const r=await pool.query('UPDATE share_links SET disabled_at=NULL WHERE id=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>NOW()) RETURNING id',[req.params.id]);if(!r.rowCount)return res.status(404).json({error:'Link cannot be restored because it is revoked or expired.'});await audit(req.user.id,'hr_share_restored','hr',null,{share_id:Number(req.params.id)});}else{const r=await pool.query('UPDATE share_links SET disabled_at=NOW() WHERE id=$1 AND revoked_at IS NULL RETURNING id',[req.params.id]);if(!r.rowCount)return res.status(404).json({error:'Link not found or permanently revoked.'});await audit(req.user.id,'hr_share_disabled','hr',null,{share_id:Number(req.params.id)});}res.json({ok:true});});
app.delete('/api/hr/shares/:id',auth,async(req,res)=>{if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can delete HR share links.'});const r=await pool.query('DELETE FROM share_links WHERE id=$1 RETURNING id',[req.params.id]);if(!r.rowCount)return res.status(404).json({error:'Link not found.'});await audit(req.user.id,'hr_share_deleted','hr',null,{share_id:Number(req.params.id)});res.json({ok:true});});
async function getShare(req,res){const hash=crypto.createHash('sha256').update(req.params.token).digest('hex');const r=await pool.query('SELECT s.*,COALESCE(u.display_name,rec.title) AS display_name,u.username,rec.title AS hr_record_name,rec.data AS hr_record_data FROM share_links s LEFT JOIN users u ON u.id=s.owner_user_id LEFT JOIN records rec ON rec.id=s.owner_record_id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND s.disabled_at IS NULL AND (s.expires_at IS NULL OR s.expires_at>NOW()) AND (s.owner_record_id IS NOT NULL OR u.active=TRUE)',[hash]);if(!r.rowCount)return null;await pool.query('UPDATE share_links SET last_used_at=NOW() WHERE id=$1',[r.rows[0].id]);return r.rows[0];}
app.get('/api/public/hr/:token',async(req,res)=>{const s=await getShare(req,res);if(!s)return res.status(404).json({error:'This HR link is invalid, expired or revoked.'});const r=s.owner_record_id?await pool.query("SELECT id,module,title,data,created_at,updated_at FROM records WHERE module='hr' AND (id=$1 OR data->>'hr_profile_record_id'=$1::text) ORDER BY created_at ASC,id ASC",[s.owner_record_id]):await pool.query("SELECT id,module,title,data,created_at,updated_at FROM records WHERE module='hr' AND owner_user_id=$1 ORDER BY created_at ASC,id ASC",[s.owner_user_id]);res.json({hr:{display_name:s.display_name},can_view:s.can_view,can_edit:s.can_edit,records:r.rows.map(x=>publicRecord(x,'hr'))});});
app.post('/api/public/hr/:token/records',async(req,res)=>{const s=await getShare(req,res);if(!s)return res.status(404).json({error:'This HR link is invalid, expired or revoked.'});if(!s.can_edit)return res.status(403).json({error:'This link is view-only.'});const data={...(req.body?.data||{})};if(s.owner_record_id)data.hr_profile_record_id=String(s.owner_record_id);const title=String(req.body?.title||data.nickname||data.name||'Recruitment entry').slice(0,240);const r=await pool.query("INSERT INTO records(module,owner_user_id,title,data,created_by,updated_by) VALUES('hr',$1,$2,$3,$4,$4) RETURNING id,module,title,data,created_at,updated_at",[s.owner_user_id,title,protectData(data),s.created_by]);await audit(s.created_by,'hr_shared_record_created','hr',r.rows[0].id,{share_id:s.id});res.status(201).json({record:publicRecord(r.rows[0],'hr')});});
app.patch('/api/public/hr/:token/records/:id',async(req,res)=>{const s=await getShare(req,res);if(!s)return res.status(404).json({error:'This HR link is invalid, expired or revoked.'});if(!s.can_edit)return res.status(403).json({error:'This link is view-only.'});const existing=await pool.query("SELECT * FROM records WHERE id=$1 AND module='hr'",[req.params.id]);if(!existing.rowCount)return res.status(404).json({error:'Record not found.'});const row=existing.rows[0];const allowed=s.owner_record_id?(Number(row.id)===Number(s.owner_record_id)||String(row.data?.hr_profile_record_id||'')===String(s.owner_record_id)):Number(row.owner_user_id)===Number(s.owner_user_id);if(!allowed)return res.status(404).json({error:'Record not found.'});const data=req.body?.data;if(!data||typeof data!=='object')return res.status(400).json({error:'Record data is required.'});const merged={...(row.data||{}),...data};if(s.owner_record_id)merged.hr_profile_record_id=String(s.owner_record_id);const title=String(req.body?.title||merged.nickname||merged.name||row.title).slice(0,240);const r=await pool.query("UPDATE records SET title=$1,data=$2,updated_at=NOW(),updated_by=$3 WHERE id=$4 RETURNING id,module,title,data,created_at,updated_at",[title,protectData(merged),s.created_by,req.params.id]);res.json({record:publicRecord(r.rows[0],'hr')});});


app.get('/api/search',auth,async(req,res)=>{if(!modulePermission(req.user,'search',false))return res.status(403).json({error:'Global Search is not enabled for this studio.'});const q=String(req.query.q||'').trim();if(q.length<2)return res.json({results:[]});const pattern=`%${q}%`;const args=[pattern,pattern,pattern];let sql="SELECT id,module,title,data,owner_user_id,updated_at FROM records WHERE (title ILIKE $1 OR data::text ILIKE $2 OR module ILIKE $3)";if(req.user.role==='hr'){sql+=' AND module=\'hr\' AND owner_user_id=$4';args.push(req.user.id);}else if(req.user.role!=='super_admin'){const allowed=PERMISSION_MODULES.filter(k=>modulePermission(req.user,k,false));if(!allowed.length)return res.json({results:[]});sql+=' AND module=ANY($4::text[])';args.push(allowed);}sql+=' ORDER BY updated_at DESC LIMIT 100';const r=await pool.query(sql,args);res.json({results:r.rows.map(x=>publicRecord(x,req.user.role))});});
app.get('/api/teams',auth,requireModule('chatting',false),async(req,res)=>{const r=await pool.query('SELECT id,name,created_at FROM custom_teams ORDER BY created_at,id');res.json({teams:r.rows});});
app.post('/api/teams',auth,requireAdmin,requireModule('chatting',true),async(req,res)=>{const name=String(req.body?.name||'').trim();if(!name||name.length>80)return res.status(400).json({error:'Team name is required (maximum 80 characters).'});try{const r=await pool.query('INSERT INTO custom_teams(name,created_by) VALUES($1,$2) RETURNING id,name,created_at',[name,req.user.id]);await audit(req.user.id,'team_created','team_'+r.rows[0].id,null,{name});res.status(201).json({team:r.rows[0]});}catch(e){if(e.code==='23505')return res.status(409).json({error:'A team with this name already exists.'});throw e;}});
app.delete('/api/teams/:id',auth,requireAdmin,requireModule('chatting',true),async(req,res)=>{
  const id=Number(req.params.id);
  if(!Number.isSafeInteger(id)||id<1)return res.status(400).json({error:'Invalid team ID.'});
  const t=await pool.query('SELECT id,name FROM custom_teams WHERE id=$1',[id]);
  if(!t.rowCount)return res.status(404).json({error:'Team not found.'});
  const module='team_'+id,client=await pool.connect();
  try{
    await client.query('BEGIN');
    const removed=await client.query('DELETE FROM records WHERE module=$1 RETURNING id',[module]);
    await client.query('DELETE FROM custom_teams WHERE id=$1',[id]);
    await client.query('COMMIT');
    await audit(req.user.id,'team_deleted',module,null,{name:t.rows[0].name,deleted_records:removed.rowCount});
    res.json({ok:true,deleted_records:removed.rowCount});
  }catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
});

function monthsEmployed(dateValue, now=new Date()){
  if(!dateValue)return 0;
  const start=new Date(String(dateValue).slice(0,10)+'T00:00:00Z');
  if(Number.isNaN(start.getTime())||start>now)return 0;
  let months=(now.getUTCFullYear()-start.getUTCFullYear())*12+(now.getUTCMonth()-start.getUTCMonth());
  if(now.getUTCDate()<start.getUTCDate())months--;
  return Math.max(0,months);
}
app.get('/api/payroll',auth,requireModule('payroll',false),async(req,res)=>{
  const q=await pool.query(`SELECT p.*,COALESCE(NULLIF(r.data->>'join_date',''),p.employment_date::text) AS current_join_date,
    COALESCE(NULLIF(r.data->>'nickname',''),NULLIF(r.data->>'name',''),p.employee_nickname) AS current_nickname,
    COALESCE(NULLIF(r.data->>'position',''),p.employee_position) AS current_position
    FROM payroll_entries p LEFT JOIN records r ON r.id=p.hr_record_id AND r.module='hr'
    ORDER BY p.updated_at DESC,p.id DESC`);
  res.json({entries:q.rows.map(x=>({...x,employment_date:x.current_join_date||null,employee_nickname:x.current_nickname||'',employee_position:x.current_position||'',months_employed:monthsEmployed(x.current_join_date),total_salary:Number(x.base_salary)+Number(x.commission)+Number(x.bonus)-Number(x.fine)}))});
});
app.post('/api/payroll',auth,requireModule('payroll',true),async(req,res)=>{
  const {hr_record_id,base_salary=0,commission=0,bonus=0,fine=0,remarks=''}=req.body||{};
  const hr=await pool.query("SELECT id,data,title FROM records WHERE id=$1 AND module='hr'",[hr_record_id]);
  if(!hr.rowCount)return res.status(400).json({error:'Select a valid HR employee record.'});
  const d=hr.rows[0].data||{};
  const vals=[Number(base_salary),Number(commission),Number(bonus),Number(fine)];
  if(vals.some(v=>!Number.isFinite(v)||v<0))return res.status(400).json({error:'Salary amounts must be valid non-negative numbers.'});
  const nickname=String(d.nickname||d.name||hr.rows[0].title||'').slice(0,240);
  const position=String(d.position||'').slice(0,240);
  const joinDate=d.join_date||null;
  const q=await pool.query(`INSERT INTO payroll_entries(hr_record_id,employment_date,employee_nickname,employee_position,base_salary,commission,bonus,fine,remarks,created_by,updated_by)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10) RETURNING *`,
    [hr_record_id,joinDate,nickname,position,...vals,String(remarks||'').slice(0,3000),req.user.id]);
  await audit(req.user.id,'payroll_created','payroll',q.rows[0].id,{hr_record_id:Number(hr_record_id)});
  res.status(201).json({entry:q.rows[0]});
});
app.patch('/api/payroll/:id',auth,requireModule('payroll',true),async(req,res)=>{
  const {hr_record_id,base_salary=0,commission=0,bonus=0,fine=0,remarks=''}=req.body||{};
  const hr=await pool.query("SELECT id,data,title FROM records WHERE id=$1 AND module='hr'",[hr_record_id]);
  if(!hr.rowCount)return res.status(400).json({error:'Select a valid HR employee record.'});
  const vals=[Number(base_salary),Number(commission),Number(bonus),Number(fine)];
  if(vals.some(v=>!Number.isFinite(v)||v<0))return res.status(400).json({error:'Salary amounts must be valid non-negative numbers.'});
  const d=hr.rows[0].data||{}, nickname=String(d.nickname||d.name||hr.rows[0].title||'').slice(0,240), position=String(d.position||'').slice(0,240);
  const q=await pool.query(`UPDATE payroll_entries SET hr_record_id=$1,employment_date=$2,employee_nickname=$3,employee_position=$4,base_salary=$5,commission=$6,bonus=$7,fine=$8,remarks=$9,updated_by=$10,updated_at=NOW() WHERE id=$11 RETURNING *`,
    [hr_record_id,d.join_date||null,nickname,position,...vals,String(remarks||'').slice(0,3000),req.user.id,req.params.id]);
  if(!q.rowCount)return res.status(404).json({error:'Payroll record not found.'});
  await audit(req.user.id,'payroll_updated','payroll',Number(req.params.id),{hr_record_id:Number(hr_record_id)});
  res.json({entry:q.rows[0]});
});
app.delete('/api/payroll/:id',auth,requireModule('payroll',true),async(req,res)=>{
  const q=await pool.query('DELETE FROM payroll_entries WHERE id=$1 RETURNING id',[req.params.id]);
  if(!q.rowCount)return res.status(404).json({error:'Payroll record not found.'});
  await audit(req.user.id,'payroll_deleted','payroll',Number(req.params.id));
  res.json({ok:true});
});

app.get('/api/stats',auth,async(req,res)=>{if(!['super_admin','admin'].includes(req.user.role))return res.status(403).json({error:'Administrator permission required.'});const users=await pool.query("SELECT COUNT(*)::int AS employees FROM users WHERE role IN ('hr','editor','viewer') AND active=TRUE");const totals=await pool.query("SELECT module,COUNT(*)::int AS count FROM records GROUP BY module");const rows=await pool.query("SELECT CASE WHEN lower(COALESCE(data->>'status','')) IN ('normal','正常') THEN 'normal' WHEN lower(COALESCE(data->>'status','')) IN ('abnormal','不正常','异常') THEN 'abnormal' ELSE COALESCE(NULLIF(data->>'status',''),'unspecified') END AS status,COUNT(*)::int AS count FROM records WHERE module IN ('resources','work_numbers','chatting','finding') GROUP BY 1");const usage=await pool.query("SELECT CASE WHEN lower(COALESCE(data->>'usage_status','')) IN ('in_use','in use','使用中') THEN 'in_use' WHEN lower(COALESCE(data->>'usage_status','')) IN ('available','unused','未使用') THEN 'available' ELSE COALESCE(NULLIF(data->>'usage_status',''),'unspecified') END AS status,COUNT(*)::int AS count FROM records WHERE module IN ('resources','work_numbers','chatting','finding') GROUP BY 1");const hr=await pool.query("SELECT COUNT(*)::int AS total,COALESCE(SUM(NULLIF(data->>'effective','')::numeric),0)::int AS effective FROM records WHERE module='hr'");const finding=await pool.query("SELECT COUNT(DISTINCT COALESCE(NULLIF(BTRIM(data->>'employee_id'),''),id::text))::int AS people,COUNT(DISTINCT COALESCE(NULLIF(BTRIM(data->>'employee_id'),''),id::text))::int AS effective FROM records WHERE module='finding'");const accountRecords=await pool.query("SELECT COUNT(*)::int AS total FROM records WHERE module IN ('finding','chatting','resources','work_numbers')");const chatting=await pool.query("SELECT COUNT(DISTINCT COALESCE(NULLIF(BTRIM(data->>'employee_id'),''),id::text))::int AS people,COUNT(*)::int AS accounts FROM records WHERE module='chatting'");const findingAccounts=await pool.query("SELECT COUNT(*)::int AS accounts FROM records WHERE module='finding'");const teams=await pool.query('SELECT t.id,t.name,COUNT(r.id)::int AS accounts,COUNT(DISTINCT COALESCE(NULLIF(BTRIM(r.data->>\'employee_id\'),\'\'),r.id::text))::int AS people FROM custom_teams t LEFT JOIN records r ON r.module=\'team_\'||t.id GROUP BY t.id,t.name ORDER BY t.created_at,t.id');res.json({teams:teams.rows,employees:users.rows[0].employees,hr:hr.rows[0],finding:{...finding.rows[0],accounts:findingAccounts.rows[0].accounts},chatting:chatting.rows[0],account_records:accountRecords.rows[0].total,modules:Object.fromEntries(totals.rows.map(x=>[x.module,x.count])),status:Object.fromEntries(rows.rows.map(x=>[x.status||'unspecified',x.count])),usage:Object.fromEntries(usage.rows.map(x=>[x.status||'unspecified',x.count]))});});
app.post('/api/assignments',auth,async(req,res)=>{let {record_id,assigned_to,team='',device='',status='in_use',notes='',platform_nickname=''}=req.body||{};if(platform_nickname)platform_nickname=canonicalPlatformValue(platform_nickname);if(!record_id||!assigned_to)return res.status(400).json({error:'Record and assignee are required.'});const source=await pool.query('SELECT module FROM records WHERE id=$1',[record_id]);if(!source.rowCount)return res.status(404).json({error:'Record not found.'});if(!canAccessModule(req.user,'assignments',true)||!canAccessModule(req.user,source.rows[0].module,true))return res.status(403).json({error:'No assignment permission for this module.'});try{const r=await pool.query('INSERT INTO assignments(record_id,assigned_to,team,device,status,notes,created_by,platform_nickname) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(record_id) DO UPDATE SET assigned_to=EXCLUDED.assigned_to,team=EXCLUDED.team,device=EXCLUDED.device,status=EXCLUDED.status,notes=EXCLUDED.notes,platform_nickname=EXCLUDED.platform_nickname RETURNING *',[record_id,assigned_to,team,device,status,notes,req.user.id,platform_nickname]);await audit(req.user.id,'assignment_updated',null,record_id,{assigned_to,team,device,status});res.json({assignment:r.rows[0]});}catch(e){if(e.code==='23503')return res.status(404).json({error:'Record not found.'});throw e;}});
app.get('/api/assignments',auth,async(req,res)=>{const r=await pool.query('SELECT a.*,r.module,r.title,r.data FROM assignments a JOIN records r ON r.id=a.record_id ORDER BY a.created_at DESC');res.json({assignments:r.rows.filter(x=>canAccessModule(req.user,'assignments',false)&&canAccessModule(req.user,x.module,false))});});
app.get('/api/records/:module/:id/comments',auth,async(req,res)=>{if(!canAccessModule(req.user,req.params.module,false))return res.status(403).json({error:'No module permission.'});const r=await pool.query('SELECT c.*,u.display_name FROM comments c LEFT JOIN users u ON u.id=c.user_id WHERE c.module=$1 AND c.record_id=$2 ORDER BY c.created_at',[req.params.module,req.params.id]);res.json({comments:r.rows});});
app.post('/api/records/:module/:id/comments',auth,async(req,res)=>{if(!canAccessModule(req.user,req.params.module,true))return res.status(403).json({error:'No edit permission.'});const body=String(req.body?.body||'').trim();if(!body||body.length>3000)return res.status(400).json({error:'Comment must be between 1 and 3000 characters.'});const check=await pool.query('SELECT id,owner_user_id FROM records WHERE id=$1 AND module=$2',[req.params.id,req.params.module]);if(!check.rowCount)return res.status(404).json({error:'Record not found.'});if(req.params.module==='hr'&&req.user.role==='hr'&&Number(check.rows[0].owner_user_id)!==Number(req.user.id))return res.status(404).json({error:'Record not found.'});if(req.params.module==='hr'&&!['super_admin','admin','hr'].includes(req.user.role))return res.status(403).json({error:'No access.'});const r=await pool.query('INSERT INTO comments(module,record_id,user_id,body) VALUES($1,$2,$3,$4) RETURNING *',[req.params.module,req.params.id,req.user.id,body]);res.status(201).json({comment:r.rows[0]});});
app.get('/api/audit',auth,requireModule('audit',false),async(req,res)=>{const r=req.user.role==='super_admin'?await pool.query('SELECT a.*,u.username,u.display_name FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC'):await pool.query('SELECT a.*,u.username,u.display_name FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id WHERE u.workspace_id=$1 ORDER BY a.created_at DESC',[req.user.workspace_id]);res.json({logs:r.rows});});
// Keep each account's role-specific login URL in the address bar. After sign-out,
// reloading this same URL returns the same role-branded login page instead of the
// shared Super Admin landing page.
const sendRoleLoginPage=(req,res)=>{res.set('Cache-Control','no-store');res.sendFile(path.join(__dirname,'public','index.html'));};
app.get('/super-admin-login/:username',sendRoleLoginPage);
app.get('/admin-login/:username',sendRoleLoginPage);
app.get('/editor-login/:username',sendRoleLoginPage);
app.get('/hr-login/:username',sendRoleLoginPage);
app.get('/viewer-login/:username',sendRoleLoginPage);
app.get('/employee-login/:username',sendRoleLoginPage);
app.get('/user-login/:username',sendRoleLoginPage);
app.get('/account-login/:token',(req,res)=>{
  res.set('Cache-Control','no-store');
  res.redirect('/?login_token='+encodeURIComponent(req.params.token));
});
app.get('/hr-share/:token',(_req,res)=>res.sendFile(path.join(__dirname,'public','share.html')));
app.get('*',(_req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:'Unexpected server error.'});});
init().then(()=>app.listen(PORT,()=>console.log(`HR Account Management running on ${PORT}`))).catch(err=>{console.error('Startup failed:',err);process.exit(1);});
app.get('/api/upgrade-info',auth,async(req,res)=>{
  const plans=await pool.query("SELECT plan_key,plan_name,monthly_price,yearly_price,lifetime_price,employee_limit,admin_limit FROM plan_catalog ORDER BY CASE plan_key WHEN 'starter' THEN 1 WHEN 'professional' THEN 2 ELSE 3 END");
  res.json({error:'This feature is available on Professional and Business plans.',plans:plans.rows,telegram_contact:req.user.telegram_contact||'',quota:{used:0,limit:0,kind:'feature',plan_tier:req.user.plan_tier||'starter'}});
});

