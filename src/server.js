import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import multer from 'multer';
import sharp from 'sharp';
import { z } from 'zod';
import { randomBytes, scrypt as rawScrypt, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';
import { mkdir, unlink } from 'node:fs/promises';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { networkInterfaces } from 'node:os';
import { initDatabase, pool } from './db.js';
import { privacy } from './privacy.js';
import {can,permissionsFor,permissionCatalog,permissionKeys,normalizePermissions} from './permissions.js';
const app = express(), scrypt = promisify(rawScrypt);
const uploadDirectory = resolve(dirname(fileURLToPath(import.meta.url)), '../uploads');
await mkdir(uploadDirectory, {recursive:true});
const origins = new Set((process.env.FRONTEND_ORIGINS || 'http://localhost:4200,http://127.0.0.1:4200').split(','));
if (process.env.NODE_ENV !== 'production') for (const interfaces of Object.values(networkInterfaces())) for (const item of interfaces || []) if (item.family==='IPv4') origins.add(`http://${item.address}:4200`);
app.use(helmet());
app.use('/api',(_req,res,next)=>{res.set('Cache-Control','no-store');next();});
app.use(cors({origin(origin,callback){callback(null,!origin || origins.has(origin));},credentials:true}));
app.use((req,res,next)=>{if(!['GET','HEAD','OPTIONS'].includes(req.method) && req.headers.origin && !origins.has(req.headers.origin)) return res.status(403).json({error:'Origine non autorizzata'});next();});
app.use(express.json({limit:'1mb'}));app.use(cookieParser());
app.use('/api', rateLimit({windowMs:60_000,limit:600,standardHeaders:'draft-8',legacyHeaders:false,message:{error:'Troppe richieste. Riprova tra un minuto.'}}));
const authLimit = rateLimit({windowMs:15*60_000,limit:30,standardHeaders:'draft-8',legacyHeaders:false,message:{error:'Troppi tentativi. Riprova tra 15 minuti.'}});
const wrap = fn => (req,res,next)=>Promise.resolve(fn(req,res,next)).catch(next);
const hash = text => createHash('sha256').update(text).digest('hex');
const publicOwner = o => ({id:o.id,name:o.name,agency:o.agency,email:o.email,role:o.role,enabled:!!o.enabled,mustChangePassword:!!o.must_change_password,logoSize:o.logo_size,permissions:permissionsFor(o),privacyAccepted:o.privacy_version===privacy.version,primaryColor:o.primary_color,accentColor:o.accent_color});
const denied=res=>res.status(403).json({error:'Non hai il permesso per questa funzione'});
const requirePermission=key=>(req,res,next)=>can(req.user,key)?next():denied(res);
const requireAny=keys=>(req,res,next)=>keys.some(key=>can(req.user,key))?next():denied(res);
const managers=(req,res,next)=>req.user.role!=='employee'?next():denied(res);
const platform=(req,res,next)=>req.user.role==='platform_admin'?next():denied(res);
async function passwordHash(password){const salt=randomBytes(16).toString('hex'),key=await scrypt(password,salt,64);return salt+':'+key.toString('hex');}
async function verifyPassword(password,stored){const [salt,key]=stored.split(':');return timingSafeEqual(Buffer.from(key,'hex'),await scrypt(password,salt,64));}
function visibleClient(req,client){
 let result={...client};
 if(!can(req.user,'clients.view')) result=Object.fromEntries(['id','name','color','logo_file','start_date','end_date','reels_per_month','posts_per_month','stories_per_month','shootings_per_month'].map(key=>[key,client[key]]));
 if(!can(req.user,'finances.view')){delete result.monthly_fee;delete result.payment_day;}
 if(!can(req.user,'clients.notes.view'))delete result.notes;
 return result;
}
function visibleEvent(req,event){const result={...event};if(!can(req.user,'finances.view')){delete result.amount;if(event.kind==='payment'){delete result.notes;result.title='Pagamento';}}return result;}

const cookieOptions={httpOnly:true,sameSite:'strict',secure:process.env.NODE_ENV==='production',path:'/'};
async function createSession(res,id){const token=randomBytes(32).toString('hex');await pool.query('INSERT INTO sessions (token_hash, owner_id, expires_at) VALUES (?, ?, DATE_ADD(NOW(), INTERVAL 7 DAY))',[hash(token),id]);res.cookie('mv_session',token,{...cookieOptions,maxAge:7*86400000});}
const auth=wrap(async(req,res,next)=>{
 const token=req.cookies.mv_session;if(!token)return res.status(401).json({error:'Accedi per continuare'});
 const [rows]=await pool.query('SELECT o.* FROM owners o JOIN sessions s ON s.owner_id=o.id WHERE s.token_hash=? AND s.expires_at>NOW()',[hash(token)]);
 if(!rows[0])return res.status(401).json({error:'Sessione scaduta. Accedi nuovamente'});
 req.user=rows[0];req.owner=req.user;
 if(req.user.role==='employee'){const [tenants]=await pool.query("SELECT * FROM owners WHERE id=? AND role IN ('owner','platform_admin')",[req.user.tenant_owner_id]);req.owner=tenants[0];}
 if(!req.user.enabled || !req.owner?.enabled)return res.status(401).json({error:'Account sospeso. Contatta l’amministratore.'});
 next();
});
const consent=(req,res,next)=>req.user.must_change_password?res.status(403).json({error:'Imposta una nuova password per continuare'}):req.user.privacy_version===privacy.version?next():res.status(403).json({error:'Prendi visione della privacy per continuare'});
const string=(max=150)=>z.preprocess(v=>v==null?'':v,z.string().trim().max(max).default(''));
const color=z.string().regex(/^#[0-9a-fA-F]{6}$/);
const date=z.string().regex(/^\d{4}-\d{2}-\d{2}$/).refine(v=>{const d=new Date(v+'T12:00:00Z');return !isNaN(d.getTime()) && d.toISOString().slice(0,10)===v;},'Data non valida');
const id=z.coerce.number().int().positive();
const clientSchema=z.object({name:z.string().trim().min(1).max(150),sector:string(100),contact_name:string(),email:z.union([z.email(),z.literal('')]).default(''),phone:string(50),address:string(300),vat_number:string(40),instagram:string(200),tiktok:string(200),facebook:string(300),website:string(300),drive_url:z.string().trim().max(2048).default('').refine(v=>{if(!v)return true;try{const u=new URL(v);return u.protocol==='https:' && ['drive.google.com','docs.google.com'].includes(u.hostname) && !u.username && !u.password;}catch{return false;}},{message:'Inserisci un link HTTPS di Google Drive o Google Docs'}),monthly_fee:z.coerce.number().min(0).max(99999999).default(0),shootings_per_month:z.coerce.number().int().min(0).max(1000),reels_per_month:z.coerce.number().int().min(0).max(1000),posts_per_month:z.coerce.number().int().min(0).max(1000),stories_per_month:z.coerce.number().int().min(0).max(1000),payment_day:z.coerce.number().int().min(1).max(31).default(1),start_date:date,end_date:z.union([date,z.literal(''),z.null()]).transform(v=>v||null),color,notes:string(10000)}).refine(v=>!v.end_date || v.end_date>=v.start_date,{message:'La fine contratto precede l’inizio',path:['end_date']});
async function ownedClient(req,clientId){const [rows]=await pool.query('SELECT * FROM clients WHERE id=? AND owner_id=?',[id.parse(clientId),req.owner.id]);if(!rows[0]){const e=new Error('Cliente non trovato');e.status=404;throw e;}return rows[0];}
app.get('/api/health',wrap(async(_req,res)=>{await pool.query('SELECT 1');res.json({status:'ok',database:'connected'});}));
app.get('/api/privacy',(_req,res)=>res.json(privacy));
app.post('/api/auth/register',(_req,res)=>res.status(403).json({error:'La registrazione pubblica è disabilitata. L’account viene creato da MV TechCore.'}));
app.post('/api/auth/login',authLimit,wrap(async(req,res)=>{
 const value=z.object({email:z.email().max(254).transform(v=>v.toLowerCase()),password:z.string().min(1).max(128)}).parse(req.body);
 const [rows]=await pool.query('SELECT * FROM owners WHERE email=?',[value.email]);
 const [salt,key]=(rows[0]?.password_hash || '00000000000000000000000000000000:'+ '00'.repeat(64)).split(':');
 const candidate=await scrypt(value.password,salt,64);
 if(!rows[0] || !timingSafeEqual(Buffer.from(key,'hex'),candidate))return res.status(401).json({error:'Email o password non corretti'});
 if(!rows[0].enabled)return res.status(403).json({error:'Account sospeso. Contatta l’amministratore.'});
 if(rows[0].role==='employee'){const [tenant]=await pool.query("SELECT enabled FROM owners WHERE id=? AND role IN ('owner','platform_admin')",[rows[0].tenant_owner_id]);if(!tenant[0]?.enabled)return res.status(403).json({error:'Workspace sospeso. Contatta l’amministratore.'});}
 if(req.cookies.mv_session)await pool.query('DELETE FROM sessions WHERE token_hash=?',[hash(req.cookies.mv_session)]);
 await createSession(res,rows[0].id);res.json(publicOwner(rows[0]));
}));
app.get('/api/auth/me',auth,(req,res)=>res.json(publicOwner(req.user)));
app.post('/api/auth/password',auth,authLimit,wrap(async(req,res)=>{const v=z.object({currentPassword:z.string().min(1).max(128),newPassword:z.string().min(10).max(128)}).parse(req.body);if(!await verifyPassword(v.currentPassword,req.user.password_hash))return res.status(400).json({error:'Password attuale non corretta'});if(v.currentPassword===v.newPassword)return res.status(400).json({error:'Scegli una password diversa da quella temporanea'});await pool.query('UPDATE owners SET password_hash=?,must_change_password=FALSE WHERE id=?',[await passwordHash(v.newPassword),req.user.id]);await pool.query('DELETE FROM sessions WHERE owner_id=?',[req.user.id]);await createSession(res,req.user.id);res.json(publicOwner({...req.user,must_change_password:false}));}));
app.post('/api/auth/logout',wrap(async(req,res)=>{if(req.cookies.mv_session)await pool.query('DELETE FROM sessions WHERE token_hash=?',[hash(req.cookies.mv_session)]);res.clearCookie('mv_session',cookieOptions).json({ok:true});}));
app.post('/api/auth/privacy',auth,wrap(async(req,res)=>{z.object({accepted:z.literal(true),version:z.literal(privacy.version)}).parse(req.body);await pool.query('UPDATE owners SET privacy_version=?, privacy_accepted_at=NOW() WHERE id=?',[privacy.version,req.user.id]);res.json(publicOwner({...req.user,privacy_version:privacy.version}));}));
app.use('/api',auth,consent);

app.get('/api/permissions',managers,(_req,res)=>res.json(permissionCatalog));
app.put('/api/preferences/logo-size',wrap(async(req,res)=>{const v=z.object({logoSize:z.coerce.number().int().min(48).max(200)}).parse(req.body);await pool.query('UPDATE owners SET logo_size=? WHERE id=?',[v.logoSize,req.user.id]);res.json(publicOwner({...req.user,logo_size:v.logoSize}));}));
const newAccountSchema=z.object({name:z.string().trim().min(2).max(100),agency:z.string().trim().min(2).max(150),email:z.email().max(254).transform(v=>v.toLowerCase())});
const permissionSchema=z.partialRecord(z.enum(permissionKeys),z.boolean());
async function insertAccount(value,role,tenant=null,permissions=null){
 const temporaryPassword=randomBytes(18).toString('base64url');
 const [r]=await pool.query('INSERT INTO owners (name,agency,email,password_hash,role,tenant_owner_id,permissions_json,must_change_password) VALUES (?,?,?,?,?,?,?,TRUE)',[value.name,value.agency,value.email,await passwordHash(temporaryPassword),role,tenant,permissions?JSON.stringify(permissions):null]);
 const [rows]=await pool.query('SELECT * FROM owners WHERE id=?',[r.insertId]);return {account:publicOwner(rows[0]),temporaryPassword};
}
app.get('/api/admin/accounts',platform,wrap(async(_req,res)=>{const [rows]=await pool.query("SELECT id,name,agency,email,enabled,created_at,(SELECT COUNT(*) FROM owners staff WHERE staff.tenant_owner_id=o.id) AS employee_count FROM owners o WHERE role='owner' ORDER BY created_at DESC");res.json(rows.map(r=>({...r,enabled:!!r.enabled})));}));
app.post('/api/admin/accounts',platform,wrap(async(req,res)=>{res.status(201).json(await insertAccount(newAccountSchema.parse(req.body),'owner'));}));
app.put('/api/admin/accounts/:id',platform,wrap(async(req,res)=>{
 const accountId=id.parse(req.params.id),v=z.object({enabled:z.boolean()}).strict().parse(req.body);
 const [r]=await pool.query("UPDATE owners SET enabled=? WHERE id=? AND role='owner'",[v.enabled,accountId]);if(!r.affectedRows)return res.status(404).json({error:'Account non trovato'});
 if(!v.enabled)await pool.query('DELETE s FROM sessions s JOIN owners o ON o.id=s.owner_id WHERE o.id=? OR o.tenant_owner_id=?',[accountId,accountId]);res.json({ok:true});
}));
app.get('/api/team',managers,wrap(async(req,res)=>{const [rows]=await pool.query("SELECT * FROM owners WHERE tenant_owner_id=? AND role='employee' ORDER BY name",[req.owner.id]);res.json(rows.map(publicOwner));}));
app.post('/api/team',managers,wrap(async(req,res)=>{const v=z.object({name:z.string().trim().min(2).max(100),email:z.email().max(254).transform(v=>v.toLowerCase()),permissions:permissionSchema}).strict().parse(req.body);res.status(201).json(await insertAccount({...v,agency:req.owner.agency},'employee',req.owner.id,normalizePermissions(v.permissions)));}));
app.put('/api/team/:id',managers,wrap(async(req,res)=>{const v=z.object({name:z.string().trim().min(2).max(100),enabled:z.boolean(),permissions:permissionSchema}).strict().parse(req.body);const accountId=id.parse(req.params.id);const [r]=await pool.query("UPDATE owners SET name=?,enabled=?,permissions_json=? WHERE id=? AND tenant_owner_id=? AND role='employee'",[v.name,v.enabled,JSON.stringify(normalizePermissions(v.permissions)),accountId,req.owner.id]);if(!r.affectedRows)return res.status(404).json({error:'Dipendente non trovato'});await pool.query('DELETE FROM sessions WHERE owner_id=?',[accountId]);res.json({ok:true});}));
app.put('/api/settings',requirePermission('settings.edit'),wrap(async(req,res)=>{const v=z.object({primaryColor:color,accentColor:color}).parse(req.body);await pool.query('UPDATE owners SET primary_color=?,accent_color=? WHERE id=?',[v.primaryColor,v.accentColor,req.user.id]);res.json(publicOwner({...req.user,primary_color:v.primaryColor,accent_color:v.accentColor}));}));
app.get('/api/clients',requireAny(['clients.view','editorial.view','shootings.view','payments.view']),wrap(async(req,res)=>{const [rows]=await pool.query('SELECT * FROM clients WHERE owner_id=? AND archived=FALSE ORDER BY name',[req.owner.id]);res.json(rows.map(c=>visibleClient(req,c))); }));
app.post('/api/clients',requirePermission('clients.create'),wrap(async(req,res)=>{const v=clientSchema.parse(req.body);if(!can(req.user,'finances.edit')){if(v.monthly_fee!==0 || (req.body.payment_day!==undefined && v.payment_day!==1))return denied(res);v.monthly_fee=0;v.payment_day=1;}if(!can(req.user,'clients.notes.edit') && v.notes)return denied(res);const [r]=await pool.query('INSERT INTO clients SET ?',{...v,owner_id:req.owner.id});res.status(201).json(visibleClient(req,await ownedClient(req,r.insertId)));}));
app.put('/api/clients/:id',requireAny(['clients.edit','finances.edit','clients.notes.edit']),wrap(async(req,res)=>{
 const previous=await ownedClient(req,req.params.id);const body={...req.body};
 if(!can(req.user,'clients.edit')){for(const key of Object.keys(clientSchema.shape)){if(['monthly_fee','payment_day','notes'].includes(key))continue;const old=previous[key] ?? '';if(Object.hasOwn(body,key) && String(body[key] ?? '')!==String(old))return denied(res);body[key]=old;}}
 if(!can(req.user,'finances.edit')){for(const key of ['monthly_fee','payment_day']){if(Object.hasOwn(body,key) && Number(body[key])!==Number(previous[key]))return denied(res);body[key]=previous[key];}}
 if(!can(req.user,'clients.notes.edit')){if(Object.hasOwn(body,'notes') && body.notes!==(previous.notes || ''))return denied(res);body.notes=previous.notes || '';}
 const v=clientSchema.parse(body);await pool.query('UPDATE clients SET ? WHERE id=? AND owner_id=?',[v,req.params.id,req.owner.id]);res.json(visibleClient(req,await ownedClient(req,req.params.id)));
}));
app.post('/api/clients/:id/archive',requirePermission('clients.archive'),wrap(async(req,res)=>{await ownedClient(req,req.params.id);await pool.query('UPDATE clients SET archived=TRUE WHERE id=? AND owner_id=?',[req.params.id,req.owner.id]);res.json({ok:true});}));
const upload=multer({storage:multer.memoryStorage(),limits:{fileSize:5*1024*1024,files:1}});
app.post('/api/clients/:id/logo',requirePermission('logos.edit'),wrap(async(req,res,next)=>{await ownedClient(req,req.params.id);next();}),upload.single('logo'),wrap(async(req,res)=>{
 if(!req.file)return res.status(400).json({error:'Seleziona un’immagine PNG, JPEG o WebP'});
 let data;try{const image=sharp(req.file.buffer,{limitInputPixels:25_000_000});const meta=await image.metadata();if(!['png','jpeg','webp'].includes(meta.format))throw new Error();data=await image.resize(512,512,{fit:'inside',withoutEnlargement:true}).webp().toBuffer();}catch{return res.status(400).json({error:'Logo non valido. Usa PNG, JPEG o WebP (massimo 5 MB).'});}
 const previous=await ownedClient(req,req.params.id),filename=randomBytes(16).toString('hex')+'.webp';
 const {writeFile}=await import('node:fs/promises');await writeFile(resolve(uploadDirectory,filename),data);
 try{await pool.query('UPDATE clients SET logo_file=? WHERE id=?',[filename,previous.id]);}catch(e){await unlink(resolve(uploadDirectory,filename)).catch(()=>{});throw e;}
 if(previous.logo_file)await unlink(resolve(uploadDirectory,previous.logo_file)).catch(()=>{});
 res.json({logo_file:filename});
}));
app.get('/api/clients/:id/logo',requireAny(['clients.view','editorial.view','shootings.view','payments.view']),wrap(async(req,res)=>{const c=await ownedClient(req,req.params.id);if(!c.logo_file)return res.sendStatus(404);res.set('Cache-Control','private, no-cache');res.sendFile(resolve(uploadDirectory,c.logo_file));}));
function monthRange(value){const month=z.string().regex(/^\d{4}-(0[1-9]|1[0-2])$/).parse(value);const [year,m]=month.split('-').map(Number);if(year<2000 || year>2100)throw new z.ZodError([{code:'custom',message:'Anno non valido',path:['month']}]);const days=new Date(year,m,0).getDate();return {month,start:month+'-01',end:month+'-'+days,days};}
app.get('/api/editorial',requirePermission('editorial.view'),wrap(async(req,res)=>{const range=monthRange(req.query.month);const [rows]=await pool.query('SELECT e.* FROM editorial e JOIN clients c ON c.id=e.client_id WHERE c.owner_id=? AND c.archived=FALSE AND scheduled_date BETWEEN ? AND ?',[req.owner.id,range.start,range.end]);res.json(rows);}));
const editorialSchema=z.object({client_id:id,scheduled_date:date,title:string(250),content_type:z.enum(['reel','post','story']).default('reel'),pos:z.boolean(),vis:z.boolean(),cop:z.boolean(),app:z.boolean(),pub:z.boolean(),notes:string(10000)});
app.put('/api/editorial',requirePermission('editorial.view'),wrap(async(req,res)=>{
 const v=editorialSchema.parse(req.body);await ownedClient(req,v.client_id);
 const [previous]=await pool.query('SELECT * FROM editorial WHERE client_id=? AND scheduled_date=?',[v.client_id,v.scheduled_date]);
 const old=previous[0] || {title:'',content_type:'reel',notes:'',pos:0,vis:0,cop:0,app:0,pub:0};
 for(const stage of ['pos','vis','cop','app','pub']) if(!!v[stage]!==!!old[stage] && !can(req.user,'editorial.'+stage))return denied(res);
 if(['title','content_type','notes'].some(key=>v[key] !== (old[key] || '')) && !can(req.user,'editorial.content.edit'))return denied(res);
 await pool.query('INSERT INTO editorial SET ? ON DUPLICATE KEY UPDATE title=VALUES(title),content_type=VALUES(content_type),pos=VALUES(pos),vis=VALUES(vis),cop=VALUES(cop),app=VALUES(app),pub=VALUES(pub),notes=VALUES(notes)',[v]);
 const [rows]=await pool.query('SELECT * FROM editorial WHERE client_id=? AND scheduled_date=?',[v.client_id,v.scheduled_date]);res.json(rows[0]);
}));
async function generatePayments(owner,range){
 const [clients]=await pool.query('SELECT * FROM clients WHERE owner_id=? AND archived=FALSE AND start_date<=? AND (end_date IS NULL OR end_date>=?)',[owner,range.end,range.start]);
 for(const c of clients){if(Number(c.monthly_fee)<=0)continue;const due=range.month+'-'+String(Math.min(c.payment_day,range.days)).padStart(2,'0');if(due<c.start_date || (c.end_date && due>c.end_date))continue;await pool.query('INSERT IGNORE INTO events (client_id,kind,title,event_date,amount,status,generated_month) VALUES (?,\'payment\',\'Canone mensile\',?,?,\'pending\',?)',[c.id,due,c.monthly_fee,range.month]);}
}
app.get('/api/events',requireAny(['shootings.view','payments.view','dashboard.view']),wrap(async(req,res)=>{
 const range=monthRange(req.query.month),kinds=[];
 if(can(req.user,'shootings.view'))kinds.push('shooting');
 if(can(req.user,'payments.view')){kinds.push('payment');await generatePayments(req.owner.id,range);}
 if(!kinds.length)return res.json([]);
 const [rows]=await pool.query('SELECT e.*,c.name AS client_name,c.color AS client_color FROM events e JOIN clients c ON c.id=e.client_id WHERE c.owner_id=? AND c.archived=FALSE AND e.kind IN (?) AND e.event_date BETWEEN ? AND ? ORDER BY e.event_date,e.event_time,e.id',[req.owner.id,kinds,range.start,range.end]);res.json(rows.map(e=>visibleEvent(req,e)));
}));
const eventSchema=z.object({client_id:id,kind:z.enum(['shooting','payment']),title:z.string().trim().min(1).max(200),event_date:date,event_time:z.union([z.string().regex(/^([01]\d|2[0-3]):[0-5]\d(:00)?$/),z.literal(''),z.null()]).transform(v=>v||null),duration_minutes:z.coerce.number().int().min(15).max(1440),location:string(300),amount:z.coerce.number().min(0).max(99999999).default(0),status:z.enum(['planned','done','cancelled','pending','paid']),notes:string(10000)}).refine(v=>v.kind==='shooting'?['planned','done','cancelled'].includes(v.status):['pending','paid'].includes(v.status),{message:'Stato non valido per questo evento',path:['status']});
app.post('/api/events',wrap(async(req,res)=>{const v=eventSchema.parse(req.body);if(!can(req.user,(v.kind==='shooting'?'shootings':'payments')+'.create'))return denied(res);if(v.kind==='shooting')v.amount=0;await ownedClient(req,v.client_id);const [r]=await pool.query('INSERT INTO events SET ?',[v]);res.status(201).json(visibleEvent(req,{id:r.insertId,...v}));}));
app.put('/api/events/:id',wrap(async(req,res)=>{const eventId=id.parse(req.params.id),v=eventSchema.parse(req.body);if(!can(req.user,(v.kind==='shooting'?'shootings':'payments')+'.edit'))return denied(res);if(v.kind==='shooting')v.amount=0;await ownedClient(req,v.client_id);const [rows]=await pool.query('SELECT e.id,e.client_id,e.kind,e.generated_month FROM events e JOIN clients c ON c.id=e.client_id WHERE e.id=? AND c.owner_id=?',[eventId,req.owner.id]);if(!rows[0])return res.status(404).json({error:'Evento non trovato'});if(rows[0].kind!==v.kind)return res.status(400).json({error:'Il tipo di evento non può essere cambiato'});if(rows[0].generated_month && (rows[0].client_id!==v.client_id || v.kind!=='payment'))return res.status(400).json({error:'Il canone automatico deve restare associato al suo cliente'});await pool.query('UPDATE events SET ? WHERE id=?',[v,eventId]);res.json(visibleEvent(req,{id:eventId,...v}));}));
app.use((_req,res)=>res.status(404).json({error:'Endpoint non trovato'}));
app.use((error,_req,res,_next)=>{if(error.code==='ER_DUP_ENTRY')return res.status(409).json({error:'Questa email è già associata a un account'});if(error instanceof z.ZodError)return res.status(400).json({error:error.issues.map(i=>`${i.path.join('.')}: ${i.message}`).join(' · ')});if(error instanceof multer.MulterError)return res.status(400).json({error:'Logo troppo grande. Massimo 5 MB.'});if(error.type==='entity.parse.failed')return res.status(400).json({error:'Richiesta non valida'});console.error(error.message);res.status(error.status || 500).json({error:error.status?error.message:'Errore interno del server'});});
try{await initDatabase();const server=app.listen(Number(process.env.PORT||3000),'127.0.0.1',()=>console.log('API: http://localhost:'+ (process.env.PORT||3000)));
 for(const signal of ['SIGINT','SIGTERM'])process.on(signal,()=>server.close(async()=>{await pool.end();process.exit(0);}));
}catch(e){console.error('Avvio fallito:',e.message);process.exitCode=1;}
