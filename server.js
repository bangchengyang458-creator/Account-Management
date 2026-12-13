require('dotenv').config();
const express = require('express');
const path = require('path');
const crypto = require('crypto');
const fs = require('fs');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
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
const SECRET_KEYS = /password|verification_code|2fa_secret|recovery_code/i;
function encryptValue(value) { const iv=crypto.randomBytes(12); const key=crypto.createHash('sha256').update(JWT_SECRET).digest(); const cipher=crypto.createCipheriv('aes-256-gcm',key,iv); const encrypted=Buffer.concat([cipher.update(String(value),'utf8'),cipher.final()]); return `enc:v1:${iv.toString('base64')}:${cipher.getAuthTag().toString('base64')}:${encrypted.toString('base64')}`; }
function protectData(data) { const out={}; for(const [k,v] of Object.entries(data||{})) out[k]=SECRET_KEYS.test(k)&&v!==''&&v!=null&&!String(v).startsWith('enc:v1:')?encryptValue(v):v; return out; }
function decryptValue(value) { if(!String(value||'').startsWith('enc:v1:')) return value; const [,ver,ivB64,tagB64,dataB64]=String(value).split(':'); const key=crypto.createHash('sha256').update(JWT_SECRET).digest(); const decipher=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(ivB64,'base64')); decipher.setAuthTag(Buffer.from(tagB64,'base64')); return Buffer.concat([decipher.update(Buffer.from(dataB64,'base64')),decipher.final()]).toString('utf8'); }
function maskData(data) { const out={}; for(const [k,v] of Object.entries(data||{})) out[k]=SECRET_KEYS.test(k)&&v? '••••••':v; return out; }
function publicRecord(row, role='viewer') { const data={...(row.data||{})}; if(PRIVILEGED.includes(role)){for(const [k,v] of Object.entries(data))if(SECRET_KEYS.test(k)&&v)data[k]=decryptValue(v);}else return {...row,data:maskData(data)}; return {...row,data}; }
const PRIVILEGED = ['super_admin','admin'];
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '5mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/api/auth/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 15, standardHeaders: true, legacyHeaders: false }));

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
function auth(req,res,next) {
  const token = req.cookies.session || (req.headers.authorization || '').replace(/^Bearer\s+/i,'');
  if (!token) return res.status(401).json({ error: 'Authentication required.' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); } catch { return res.status(401).json({ error: 'Session expired. Please sign in again.' }); }
}
const isPrivileged = req => PRIVILEGED.includes(req.user.role) || req.user.role === 'super_admin';
function requireAdmin(req,res,next) { if (!['super_admin','admin'].includes(req.user.role)) return res.status(403).json({error:'Administrator permission required.'}); next(); }
async function audit(userId, action, module=null, recordId=null, details={}) { await pool.query('INSERT INTO audit_logs(user_id,action,module,record_id,details) VALUES($1,$2,$3,$4,$5)', [userId,action,module,recordId,details]); }
const safeUser = u => ({ id:u.id, username:u.username, display_name:u.display_name, role:u.role, active:u.active });

app.get('/api/health', async (_req,res) => { try { await pool.query('SELECT 1'); res.json({ok:true, database:'connected'}); } catch { res.status(503).json({ok:false}); } });
app.post('/api/auth/login', async (req,res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({error:'Username and password are required.'});
  const result = await pool.query('SELECT * FROM users WHERE username=$1 AND active=TRUE', [String(username).trim()]);
  const user = result.rows[0];
  if (!user || !(await bcrypt.compare(String(password), user.password_hash))) return res.status(401).json({error:'Invalid username or password.'});
  const token = signToken(user);
  res.cookie('session', token, { httpOnly:true, secure: process.env.NODE_ENV === 'production', sameSite:'strict', maxAge:12*60*60*1000 });
  await audit(user.id,'login'); res.json({user:safeUser(user)});
});
app.post('/api/auth/logout', (_req,res) => { res.clearCookie('session'); res.json({ok:true}); });
app.get('/api/auth/me', auth, async (req,res) => { const r=await pool.query('SELECT * FROM users WHERE id=$1 AND active=TRUE',[req.user.id]); if(!r.rowCount) return res.status(401).json({error:'Account disabled.'}); res.json({user:safeUser(r.rows[0])}); });
app.post('/api/users', auth, requireAdmin, async (req,res) => {
  const {username,display_name,password,role='hr'}=req.body||{};
  if(!username||!display_name||!password||password.length<12) return res.status(400).json({error:'Username, display name and a password of at least 12 characters are required.'});
  if(!['admin','editor','viewer','hr'].includes(role)) return res.status(400).json({error:'Invalid role.'});
  if(req.user.role!=='super_admin' && role==='admin') return res.status(403).json({error:'Only Super Admin can create administrators.'});
  try { const hash=await bcrypt.hash(password,12); const r=await pool.query('INSERT INTO users(username,display_name,password_hash,role) VALUES($1,$2,$3,$4) RETURNING id,username,display_name,role,active',[username,display_name,hash,role]); await audit(req.user.id,'user_created',null,null,{username,role}); res.status(201).json({user:r.rows[0]}); } catch(e) { if(e.code==='23505') return res.status(409).json({error:'Username already exists.'}); throw e; }
});
app.get('/api/users', auth, requireAdmin, async (_req,res)=>{ const r=await pool.query('SELECT id,username,display_name,role,active,created_at FROM users ORDER BY created_at DESC'); res.json({users:r.rows}); });
app.patch('/api/users/:id', auth, requireAdmin, async (req,res)=>{ const {active,role,display_name,password}=req.body||{}; const target=await pool.query('SELECT * FROM users WHERE id=$1',[req.params.id]); if(!target.rowCount) return res.status(404).json({error:'User not found.'}); if(req.user.role!=='super_admin' && target.rows[0].role==='super_admin') return res.status(403).json({error:'Cannot modify Super Admin.'}); if(target.rows[0].role==='super_admin' && active===false) return res.status(400).json({error:'Super Admin cannot be disabled here.'}); const fields=[],vals=[]; const add=(k,v)=>{vals.push(v);fields.push(`${k}=$${vals.length}`)}; if(typeof active==='boolean') add('active',active); if(display_name) add('display_name',display_name); if(role && ['admin','editor','viewer','hr'].includes(role)) add('role',role); if(password){if(password.length<12)return res.status(400).json({error:'Password must be at least 12 characters.'});add('password_hash',await bcrypt.hash(password,12));} if(!fields.length)return res.status(400).json({error:'No valid changes.'}); vals.push(req.params.id); const r=await pool.query(`UPDATE users SET ${fields.join(',')},updated_at=NOW() WHERE id=$${vals.length} RETURNING id,username,display_name,role,active`,vals); await audit(req.user.id,'user_updated',null,null,{target_user_id:Number(req.params.id)});res.json({user:r.rows[0]}); });

// Standard module access. HR users can only access their own HR records; other roles are permission-gated.
function canAccessModule(user,module,write=false){ if(user.role==='super_admin'||user.role==='admin') return true; if(module==='hr') return user.role==='hr'; if(write) return user.role==='editor'; return ['editor','viewer'].includes(user.role); }

// Parse CSV/XLS/XLSX uploads in memory. No files are persisted on Railway.
app.post('/api/import/parse/:module', auth, express.raw({type:'application/octet-stream',limit:'15mb'}), async (req,res)=>{
  const m=req.params.module;
  if(!MODULES.includes(m)) return res.status(404).json({error:'Unknown module.'});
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
app.get('/api/records/:module', auth, async (req,res)=>{ const m=req.params.module;if(!MODULES.includes(m))return res.status(404).json({error:'Unknown module.'});if(!canAccessModule(req.user,m,false))return res.status(403).json({error:'No access.'}); let sql='SELECT r.*,u.display_name AS owner_name FROM records r LEFT JOIN users u ON u.id=r.owner_user_id WHERE r.module=$1';const args=[m]; if(m==='hr' && req.user.role==='hr'){sql+=' AND r.owner_user_id=$2';args.push(req.user.id);} sql+=' ORDER BY r.updated_at DESC';const r=await pool.query(sql,args);res.json({records:r.rows.map(x=>publicRecord(x,'hr'))}); });
app.post('/api/records/:module', auth, async (req,res)=>{const m=req.params.module;if(!MODULES.includes(m))return res.status(404).json({error:'Unknown module.'});if(!canAccessModule(req.user,m,true))return res.status(403).json({error:'No edit permission.'});const data=req.body?.data||{};const owner=m==='hr'&&req.user.role==='hr'?req.user.id:(req.body?.owner_user_id||null);if(m==='hr'&&req.user.role==='hr'&&req.body?.owner_user_id&&Number(req.body.owner_user_id)!==Number(req.user.id))return res.status(403).json({error:'HR can only create records under their own profile.'});const title=String(req.body?.title||data.nickname||data.name||data.username||'Untitled').slice(0,240);const r=await pool.query('INSERT INTO records(module,owner_user_id,title,data,created_by,updated_by) VALUES($1,$2,$3,$4,$5,$5) RETURNING *',[m,owner,title,protectData(data),req.user.id]);await audit(req.user.id,'record_created',m,r.rows[0].id);res.status(201).json({record:publicRecord(r.rows[0],req.user?.role||'hr')});});
app.patch('/api/records/:module/:id', auth, async (req,res)=>{const m=req.params.module;if(!MODULES.includes(m)||!canAccessModule(req.user,m,true))return res.status(403).json({error:'No edit permission.'});const existing=await pool.query('SELECT * FROM records WHERE id=$1 AND module=$2',[req.params.id,m]);if(!existing.rowCount)return res.status(404).json({error:'Record not found.'});if(m==='hr'&&req.user.role==='hr'&&Number(existing.rows[0].owner_user_id)!==Number(req.user.id))return res.status(404).json({error:'Record not found.'});const data=req.body?.data;if(!data||typeof data!=='object')return res.status(400).json({error:'Record data is required.'});const title=String(req.body?.title||data.nickname||data.name||existing.rows[0].title).slice(0,240);const merged={...(existing.rows[0].data||{}),...data}; for(const [k,v] of Object.entries(merged)){if(SECRET_KEYS.test(k)&&(!v||String(v).includes('protected'))) merged[k]=(existing.rows[0].data||{})[k]||'';} const r=await pool.query('UPDATE records SET title=$1,data=$2,updated_by=$3,updated_at=NOW() WHERE id=$4 RETURNING *',[title,protectData(merged),req.user.id,req.params.id]);await audit(req.user.id,'record_updated',m,Number(req.params.id));res.json({record:publicRecord(r.rows[0],req.user?.role||'hr')});});
app.delete('/api/records/:module/:id', auth, async (req,res)=>{const m=req.params.module;if(!MODULES.includes(m)||!['super_admin','admin'].includes(req.user.role))return res.status(403).json({error:'Administrator permission required.'});const r=await pool.query('DELETE FROM records WHERE id=$1 AND module=$2 RETURNING id',[req.params.id,m]);if(!r.rowCount)return res.status(404).json({error:'Record not found.'});await audit(req.user.id,'record_deleted',m,Number(req.params.id));res.json({ok:true});});

// HR share links: only Super Admin can issue/revoke; link token is stored hashed, and HR can only touch records owned by its owner.
app.post('/api/hr/shares',auth,async(req,res)=>{if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can create HR share links.'});const {owner_user_id,owner_record_id,expires_at,label='HR share'}=req.body||{};let userId=owner_user_id||null,recordId=owner_record_id||null;if(recordId){const rec=await pool.query("SELECT id FROM records WHERE id=$1 AND module='hr'",[recordId]);if(!rec.rowCount)return res.status(400).json({error:'Select a valid HR employee record.'});}else{const u=await pool.query("SELECT id FROM users WHERE id=$1 AND role='hr'",[userId]);if(!u.rowCount)return res.status(400).json({error:'Select a valid HR employee or HR profile.'});}let expiry=null;if(expires_at){expiry=new Date(expires_at);if(Number.isNaN(expiry.getTime())||expiry<=new Date())return res.status(400).json({error:'Expiry must be a future date.'});}const token=crypto.randomBytes(32).toString('base64url');const hash=crypto.createHash('sha256').update(token).digest('hex');const r=await pool.query('INSERT INTO share_links(owner_user_id,owner_record_id,token_hash,label,expires_at,created_by) VALUES($1,$2,$3,$4,$5,$6) RETURNING id,owner_user_id,owner_record_id,label,expires_at,created_at',[userId,recordId,hash,label,expiry,req.user.id]);await audit(req.user.id,'hr_share_created','hr',recordId?Number(recordId):null,{share_id:r.rows[0].id,owner_user_id:userId,owner_record_id:recordId});res.status(201).json({share:r.rows[0],url:`${process.env.APP_BASE_URL||`${req.protocol}://${req.get('host')}`}/hr-share/${token}`});});
app.get('/api/hr/shares',auth,async(req,res)=>{if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can manage share links.'});const r=await pool.query('SELECT s.id,s.owner_user_id,s.owner_record_id,s.label,s.expires_at,s.revoked_at,s.created_at,s.last_used_at,COALESCE(u.display_name,rec.title) AS hr_name FROM share_links s LEFT JOIN users u ON u.id=s.owner_user_id LEFT JOIN records rec ON rec.id=s.owner_record_id ORDER BY s.created_at DESC');res.json({shares:r.rows});});
app.post('/api/hr/shares/:id/revoke',auth,async(req,res)=>{if(req.user.role!=='super_admin')return res.status(403).json({error:'Only Super Admin can revoke share links.'});const r=await pool.query('UPDATE share_links SET revoked_at=NOW() WHERE id=$1 AND revoked_at IS NULL RETURNING id',[req.params.id]);if(!r.rowCount)return res.status(404).json({error:'Active share link not found.'});await audit(req.user.id,'hr_share_revoked','hr',null,{share_id:Number(req.params.id)});res.json({ok:true});});
async function getShare(req,res){const hash=crypto.createHash('sha256').update(req.params.token).digest('hex');const r=await pool.query('SELECT s.*,COALESCE(u.display_name,rec.title) AS display_name,u.username,rec.title AS hr_record_name,rec.data AS hr_record_data FROM share_links s LEFT JOIN users u ON u.id=s.owner_user_id LEFT JOIN records rec ON rec.id=s.owner_record_id WHERE s.token_hash=$1 AND s.revoked_at IS NULL AND (s.expires_at IS NULL OR s.expires_at>NOW()) AND (s.owner_record_id IS NOT NULL OR u.active=TRUE)',[hash]);if(!r.rowCount)return null;await pool.query('UPDATE share_links SET last_used_at=NOW() WHERE id=$1',[r.rows[0].id]);return r.rows[0];}
app.get('/api/public/hr/:token',async(req,res)=>{const s=await getShare(req,res);if(!s)return res.status(404).json({error:'This HR link is invalid, expired or revoked.'});const r=s.owner_record_id?await pool.query("SELECT id,module,title,data,created_at,updated_at FROM records WHERE module='hr' AND (id=$1 OR data->>'hr_profile_record_id'=$1::text) ORDER BY updated_at DESC",[s.owner_record_id]):await pool.query("SELECT id,module,title,data,created_at,updated_at FROM records WHERE module='hr' AND owner_user_id=$1 ORDER BY updated_at DESC",[s.owner_user_id]);res.json({hr:{display_name:s.display_name},can_view:s.can_view,can_edit:s.can_edit,records:r.rows.map(x=>publicRecord(x,'hr'))});});
app.post('/api/public/hr/:token/records',async(req,res)=>{const s=await getShare(req,res);if(!s)return res.status(404).json({error:'This HR link is invalid, expired or revoked.'});if(!s.can_edit)return res.status(403).json({error:'This link is view-only.'});const data={...(req.body?.data||{})};if(s.owner_record_id)data.hr_profile_record_id=String(s.owner_record_id);const title=String(req.body?.title||data.nickname||data.name||'Recruitment entry').slice(0,240);const r=await pool.query("INSERT INTO records(module,owner_user_id,title,data,created_by,updated_by) VALUES('hr',$1,$2,$3,$4,$4) RETURNING id,module,title,data,created_at,updated_at",[s.owner_user_id,title,protectData(data),s.created_by]);await audit(s.created_by,'hr_shared_record_created','hr',r.rows[0].id,{share_id:s.id});res.status(201).json({record:publicRecord(r.rows[0],'hr')});});
app.patch('/api/public/hr/:token/records/:id',async(req,res)=>{const s=await getShare(req,res);if(!s)return res.status(404).json({error:'This HR link is invalid, expired or revoked.'});if(!s.can_edit)return res.status(403).json({error:'This link is view-only.'});const existing=await pool.query("SELECT * FROM records WHERE id=$1 AND module='hr'",[req.params.id]);if(!existing.rowCount)return res.status(404).json({error:'Record not found.'});const row=existing.rows[0];const allowed=s.owner_record_id?(Number(row.id)===Number(s.owner_record_id)||String(row.data?.hr_profile_record_id||'')===String(s.owner_record_id)):Number(row.owner_user_id)===Number(s.owner_user_id);if(!allowed)return res.status(404).json({error:'Record not found.'});const data=req.body?.data;if(!data||typeof data!=='object')return res.status(400).json({error:'Record data is required.'});const merged={...(row.data||{}),...data};if(s.owner_record_id)merged.hr_profile_record_id=String(s.owner_record_id);const title=String(req.body?.title||merged.nickname||merged.name||row.title).slice(0,240);const r=await pool.query("UPDATE records SET title=$1,data=$2,updated_at=NOW(),updated_by=$3 WHERE id=$4 RETURNING id,module,title,data,created_at,updated_at",[title,protectData(merged),s.created_by,req.params.id]);res.json({record:publicRecord(r.rows[0],'hr')});});


app.get('/api/search',auth,async(req,res)=>{const q=String(req.query.q||'').trim();if(q.length<2)return res.json({results:[]});const pattern=`%${q}%`;const args=[pattern,pattern,pattern];let sql="SELECT id,module,title,data,owner_user_id,updated_at FROM records WHERE (title ILIKE $1 OR data::text ILIKE $2 OR module ILIKE $3)";if(req.user.role==='hr'){sql+=' AND (module<>\'hr\' OR owner_user_id=$4)';args.push(req.user.id);} else if(!['super_admin','admin'].includes(req.user.role)){sql+=" AND module<>'hr'";}sql+=' ORDER BY updated_at DESC LIMIT 100';const r=await pool.query(sql,args);res.json({results:r.rows.map(x=>publicRecord(x,req.user.role))});});
app.get('/api/stats',auth,async(req,res)=>{if(!['super_admin','admin'].includes(req.user.role))return res.status(403).json({error:'Administrator permission required.'});const users=await pool.query("SELECT COUNT(*)::int AS employees FROM users WHERE role IN ('hr','editor','viewer') AND active=TRUE");const totals=await pool.query("SELECT module,COUNT(*)::int AS count FROM records GROUP BY module");const rows=await pool.query("SELECT CASE WHEN lower(COALESCE(data->>'status','')) IN ('normal','正常') THEN 'normal' WHEN lower(COALESCE(data->>'status','')) IN ('abnormal','不正常','异常') THEN 'abnormal' ELSE COALESCE(NULLIF(data->>'status',''),'unspecified') END AS status,COUNT(*)::int AS count FROM records WHERE module IN ('resources','work_numbers','chatting','finding') GROUP BY 1");const usage=await pool.query("SELECT CASE WHEN lower(COALESCE(data->>'usage_status','')) IN ('in_use','in use','使用中') THEN 'in_use' WHEN lower(COALESCE(data->>'usage_status','')) IN ('available','unused','未使用') THEN 'available' ELSE COALESCE(NULLIF(data->>'usage_status',''),'unspecified') END AS status,COUNT(*)::int AS count FROM records WHERE module IN ('resources','work_numbers','chatting','finding') GROUP BY 1");const hr=await pool.query("SELECT COUNT(*)::int AS total,COALESCE(SUM(NULLIF(data->>'effective','')::numeric),0)::int AS effective FROM records WHERE module='hr'");const finding=await pool.query("SELECT COUNT(*)::int AS people,COALESCE(SUM(NULLIF(data->>'effective','')::numeric),0)::int AS effective FROM records WHERE module='finding'");const accountRecords=await pool.query("SELECT COUNT(*)::int AS total FROM records WHERE module IN ('finding','chatting','resources','work_numbers')");res.json({employees:users.rows[0].employees,hr:hr.rows[0],finding:finding.rows[0],account_records:accountRecords.rows[0].total,modules:Object.fromEntries(totals.rows.map(x=>[x.module,x.count])),status:Object.fromEntries(rows.rows.map(x=>[x.status||'unspecified',x.count])),usage:Object.fromEntries(usage.rows.map(x=>[x.status||'unspecified',x.count]))});});
app.post('/api/assignments',auth,async(req,res)=>{if(!['super_admin','admin','editor'].includes(req.user.role))return res.status(403).json({error:'No permission.'});const {record_id,assigned_to,team='',device='',status='in_use',notes='',platform_nickname=''}=req.body||{};if(!record_id||!assigned_to)return res.status(400).json({error:'Record and assignee are required.'});try{const r=await pool.query('INSERT INTO assignments(record_id,assigned_to,team,device,status,notes,created_by,platform_nickname) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(record_id) DO UPDATE SET assigned_to=EXCLUDED.assigned_to,team=EXCLUDED.team,device=EXCLUDED.device,status=EXCLUDED.status,notes=EXCLUDED.notes,platform_nickname=EXCLUDED.platform_nickname RETURNING *',[record_id,assigned_to,team,device,status,notes,req.user.id,platform_nickname]);await audit(req.user.id,'assignment_updated',null,record_id,{assigned_to,team,device,status});res.json({assignment:r.rows[0]});}catch(e){if(e.code==='23503')return res.status(404).json({error:'Record not found.'});throw e;}});
app.get('/api/assignments',auth,async(req,res)=>{const r=await pool.query('SELECT a.*,r.module,r.title,r.data FROM assignments a JOIN records r ON r.id=a.record_id ORDER BY a.created_at DESC');res.json({assignments:r.rows});});
app.get('/api/records/:module/:id/comments',auth,async(req,res)=>{const r=await pool.query('SELECT c.*,u.display_name FROM comments c LEFT JOIN users u ON u.id=c.user_id WHERE c.module=$1 AND c.record_id=$2 ORDER BY c.created_at',[req.params.module,req.params.id]);res.json({comments:r.rows});});
app.post('/api/records/:module/:id/comments',auth,async(req,res)=>{const body=String(req.body?.body||'').trim();if(!body||body.length>3000)return res.status(400).json({error:'Comment must be between 1 and 3000 characters.'});const check=await pool.query('SELECT id,owner_user_id FROM records WHERE id=$1 AND module=$2',[req.params.id,req.params.module]);if(!check.rowCount)return res.status(404).json({error:'Record not found.'});if(req.params.module==='hr'&&req.user.role==='hr'&&Number(check.rows[0].owner_user_id)!==Number(req.user.id))return res.status(404).json({error:'Record not found.'});if(req.params.module==='hr'&&!['super_admin','admin','hr'].includes(req.user.role))return res.status(403).json({error:'No access.'});const r=await pool.query('INSERT INTO comments(module,record_id,user_id,body) VALUES($1,$2,$3,$4) RETURNING *',[req.params.module,req.params.id,req.user.id,body]);res.status(201).json({comment:r.rows[0]});});
app.get('/api/audit',auth,requireAdmin,async(req,res)=>{const r=await pool.query('SELECT a.*,u.username,u.display_name FROM audit_logs a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC');res.json({logs:r.rows});});
app.get('/hr-share/:token',(_req,res)=>res.sendFile(path.join(__dirname,'public','share.html')));
app.get('*',(_req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.use((err,_req,res,_next)=>{console.error(err);res.status(500).json({error:'Unexpected server error.'});});
init().then(()=>app.listen(PORT,()=>console.log(`HR Account Management running on ${PORT}`))).catch(err=>{console.error('Startup failed:',err);process.exit(1);});
