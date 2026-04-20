'use strict';
const express  = require('express');
const http     = require('http');
const WebSocket= require('ws');
const bcrypt   = require('bcryptjs');
const jwt      = require('jsonwebtoken');
const { v4: uuid } = require('uuid');
const path     = require('path');
const fs       = require('fs');
const cors     = require('cors');
const multer   = require('multer');

const PORT       = process.env.PORT       || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'lunarx_secret_change_in_production';
const ADMIN_PASS = process.env.ADMIN_PASS || 'lunarx_admin_2024';
const DATA_DIR   = path.join(__dirname, 'data');
const PUBLIC_DIR = path.join(__dirname, 'public');
const UPLOAD_DIR = path.join(PUBLIC_DIR, 'uploads');

[DATA_DIR, UPLOAD_DIR,
  path.join(UPLOAD_DIR,'avatars'), path.join(UPLOAD_DIR,'banners'),
  path.join(UPLOAD_DIR,'servers'), path.join(UPLOAD_DIR,'messages'),
].forEach(d=>{ if(!fs.existsSync(d)) fs.mkdirSync(d,{recursive:true}); });

function makeUploader(sub, maxMB=8){
  return multer({
    storage: multer.diskStorage({
      destination:(_,__,cb)=>cb(null,path.join(UPLOAD_DIR,sub)),
      filename:(_,file,cb)=>cb(null,uuid()+path.extname(file.originalname).toLowerCase()),
    }),
    limits:{fileSize:maxMB*1024*1024},
    fileFilter:(_,file,cb)=>cb(null,true),
  });
}
const upAvatar  = makeUploader('avatars',4);
const upBanner  = makeUploader('banners',6);
const upServer  = makeUploader('servers',6);
const upMessage = makeUploader('messages',50);

function readDB(n){ const f=path.join(DATA_DIR,n+'.json'); if(!fs.existsSync(f))return{}; try{return JSON.parse(fs.readFileSync(f,'utf8'));}catch{return{};} }
function writeDB(n,d){ fs.writeFileSync(path.join(DATA_DIR,n+'.json'),JSON.stringify(d,null,2),'utf8'); }

let users=readDB('users'), servers=readDB('servers'), msgs=readDB('msgs');
let dms=readDB('dms'), friends=readDB('friends'), groups=readDB('groups');

function save(){ writeDB('users',users);writeDB('servers',servers);writeDB('msgs',msgs);writeDB('dms',dms);writeDB('friends',friends);writeDB('groups',groups); }
setInterval(save,20000);

const getFriends=uid=>{if(!friends[uid])friends[uid]={friends:[],pending:[],requests:[]};return friends[uid];};
const dmKey=(a,b)=>[a,b].sort().join('__');
const sanitize=u=>{if(!u)return null;const{password,...s}=u;return s;};
const genCode=()=>Math.random().toString(36).slice(2,8).toUpperCase();
const COLORS=['#6c8aff','#f5476c','#f5a623','#2dd4bf','#22c55e','#a78bfa','#fb923c','#e879f9','#38bdf8','#facc15'];

function authMiddleware(req,res,next){
  const token=(req.headers.authorization||'').replace('Bearer ','');
  if(!token)return res.status(401).json({error:'Sem autenticação.'});
  try{req.user=jwt.verify(token,JWT_SECRET);next();}
  catch{res.status(401).json({error:'Token inválido.'});}
}
function adminAuth(req,res,next){
  const token=(req.headers.authorization||'').replace('Bearer ','');
  try{const p=jwt.verify(token,JWT_SECRET);if(!p.admin)throw new Error();next();}
  catch{res.status(401).json({error:'Acesso negado.'});}
}
function hasPerm(s,userId,perm){
  if(s.ownerId===userId)return true;
  const m=(s.members||[]).find(m=>m.userId===userId);if(!m)return false;
  for(const rid of(m.roles||[])){const r=(s.roles||[]).find(r=>r.id===rid);if(r?.permissions.includes('admin')||r?.permissions.includes(perm))return true;}
  return false;
}

const app=express();
app.use(cors({origin:true,credentials:true}));
app.use(express.json());
app.use((_,res,next)=>{res.removeHeader('Content-Security-Policy');res.setHeader('Access-Control-Allow-Origin','*');res.setHeader('Access-Control-Allow-Methods','GET,POST,PATCH,PUT,DELETE,OPTIONS');res.setHeader('Access-Control-Allow-Headers','Content-Type,Authorization');next();});
app.options('*',(_,res)=>res.sendStatus(204));
app.use(express.static(PUBLIC_DIR,{setHeaders(res,fp){if(fp.endsWith('.html'))res.setHeader('Content-Type','text/html; charset=utf-8');}}));
app.get('/',(req,res)=>{res.setHeader('Content-Type','text/html; charset=utf-8');res.sendFile(path.join(PUBLIC_DIR,'index.html'));});

// ── AUTH
app.post('/api/register',async(req,res)=>{
  const{displayName,username,email,password}=req.body;
  if(!displayName||!username||!email||!password)return res.status(400).json({error:'Preencha todos os campos.'});
  if(password.length<8)return res.status(400).json({error:'Senha com mínimo 8 caracteres.'});
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return res.status(400).json({error:'E-mail inválido.'});
  const un=username.toLowerCase().replace(/[^a-z0-9._]/g,'');
  if(un.length<3)return res.status(400).json({error:'@usuário muito curto.'});
  const all=Object.values(users);
  if(all.find(u=>u.email===email.toLowerCase()))return res.status(400).json({error:'E-mail já cadastrado.'});
  if(all.find(u=>u.username===un))return res.status(400).json({error:'@usuário já em uso.'});
  const id=uuid();
  users[id]={id,displayName,username:un,email:email.toLowerCase(),password:await bcrypt.hash(password,10),color:COLORS[Math.floor(Math.random()*COLORS.length)],bio:'',avatar:null,banner:null,createdAt:Date.now(),privacy:{showEmail:false,showServers:true,allowDM:true,showOnline:true},prefs:{theme:'dark',compact:false,animations:true},notif:{mentions:true,messages:true,serverUpdates:false,emails:false},status:'online'};
  friends[id]={friends:[],pending:[],requests:[]};save();
  const token=jwt.sign({id,username:un},JWT_SECRET,{expiresIn:'30d'});
  res.json({token,user:sanitize(users[id])});
});

app.post('/api/login',async(req,res)=>{
  const{identifier,password}=req.body;
  const user=Object.values(users).find(u=>u.email===(identifier||'').toLowerCase()||u.username===(identifier||'').replace('@','').toLowerCase());
  if(!user||!await bcrypt.compare(password,user.password))return res.status(401).json({error:'Credenciais inválidas.'});
  user.status='online';save();
  const token=jwt.sign({id:user.id,username:user.username},JWT_SECRET,{expiresIn:'30d'});
  res.json({token,user:sanitize(user)});
});

app.get('/api/me',authMiddleware,(req,res)=>{const u=users[req.user.id];if(!u)return res.status(404).json({error:'Not found'});res.json(sanitize(u));});

app.patch('/api/me',authMiddleware,async(req,res)=>{
  const u=users[req.user.id];if(!u)return res.status(404).json({error:'Not found'});
  const{displayName,username,email,bio,color,password,newPassword,privacy,prefs,notif}=req.body;
  if(username){const un=username.toLowerCase().replace(/[^a-z0-9._]/g,'');if(Object.values(users).find(x=>x.id!==u.id&&x.username===un))return res.status(400).json({error:'@usuário já em uso.'});u.username=un;}
  if(email){if(Object.values(users).find(x=>x.id!==u.id&&x.email===email.toLowerCase()))return res.status(400).json({error:'E-mail já em uso.'});u.email=email.toLowerCase();}
  if(displayName)u.displayName=displayName;if(bio!==undefined)u.bio=bio;if(color)u.color=color;
  if(privacy)u.privacy={...u.privacy,...privacy};if(prefs)u.prefs={...u.prefs,...prefs};if(notif)u.notif={...u.notif,...notif};
  if(newPassword){if(!password)return res.status(400).json({error:'Senha atual obrigatória.'});if(!await bcrypt.compare(password,u.password))return res.status(400).json({error:'Senha atual incorreta.'});if(newPassword.length<8)return res.status(400).json({error:'Nova senha muito curta.'});u.password=await bcrypt.hash(newPassword,10);}
  save();
  const updatedSan=sanitize(u);
  // Broadcast profile update to friends and server members
  const payload={type:'PROFILE_UPDATE',user:updatedSan};
  Object.values(servers).filter(s=>s.members?.some(m=>m.userId===u.id)).forEach(s=>broadcastServer(s.id,payload));
  getFriends(u.id).friends.forEach(fid=>broadcast(fid,payload));
  res.json(updatedSan);
});

app.delete('/api/me',authMiddleware,async(req,res)=>{
  const u=users[req.user.id];if(!u)return res.status(404).json({error:'Not found'});
  if(!await bcrypt.compare(req.body.password||'',u.password))return res.status(400).json({error:'Senha incorreta.'});
  Object.values(servers).forEach(s=>{s.members=(s.members||[]).filter(m=>m.userId!==u.id);});
  delete users[u.id];delete friends[u.id];save();res.json({ok:true});
});

// ── UPLOADS
app.post('/api/upload/avatar',authMiddleware,upAvatar.single('file'),(req,res)=>{
  if(!req.file)return res.status(400).json({error:'Nenhum arquivo.'});
  const url=`/uploads/avatars/${req.file.filename}`;
  const u=users[req.user.id];
  if(u?.avatar){const old=path.join(PUBLIC_DIR,u.avatar);if(fs.existsSync(old))fs.unlink(old,()=>{});}
  if(u){u.avatar=url;save();
    const payload={type:'PROFILE_UPDATE',user:sanitize(u)};
    Object.values(servers).filter(s=>s.members?.some(m=>m.userId===u.id)).forEach(s=>broadcastServer(s.id,payload));
    getFriends(u.id).friends.forEach(fid=>broadcast(fid,payload));
  }res.json({url});
});
app.post('/api/upload/banner',authMiddleware,upBanner.single('file'),(req,res)=>{
  if(!req.file)return res.status(400).json({error:'Nenhum arquivo.'});
  const url=`/uploads/banners/${req.file.filename}`;
  const u=users[req.user.id];
  if(u?.banner){const old=path.join(PUBLIC_DIR,u.banner);if(fs.existsSync(old))fs.unlink(old,()=>{});}
  if(u){u.banner=url;save();
    const payload={type:'PROFILE_UPDATE',user:sanitize(u)};
    Object.values(servers).filter(s=>s.members?.some(m=>m.userId===u.id)).forEach(s=>broadcastServer(s.id,payload));
    getFriends(u.id).friends.forEach(fid=>broadcast(fid,payload));
  }res.json({url});
});
app.post('/api/upload/server/:id',authMiddleware,upServer.single('file'),(req,res)=>{
  const s=servers[req.params.id];
  if(!s||!hasPerm(s,req.user.id,'manage_server'))return res.status(403).json({error:'Sem permissão.'});
  if(!req.file)return res.status(400).json({error:'Nenhum arquivo.'});
  const field=req.query.field==='banner'?'banner':'icon';
  const url=`/uploads/servers/${req.file.filename}`;
  if(s[field]){const old=path.join(PUBLIC_DIR,s[field]);if(fs.existsSync(old))fs.unlink(old,()=>{});}
  s[field]=url;save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json({url});
});
app.post('/api/upload/message',authMiddleware,upMessage.single('file'),(req,res)=>{
  if(!req.file)return res.status(400).json({error:'Nenhum arquivo.'});
  const isVideo=/\.(mp4|webm|mov)$/i.test(req.file.originalname);
  const isAudio=/\.(mp3|wav|ogg)$/i.test(req.file.originalname);
  const isImage=/\.(jpe?g|png|gif|webp|svg)$/i.test(req.file.originalname);
  res.json({url:`/uploads/messages/${req.file.filename}`,originalName:req.file.originalname,size:req.file.size,type:isVideo?'video':isAudio?'audio':isImage?'image':'file'});
});

// ── USERS
app.get('/api/users/search',authMiddleware,(req,res)=>{
  const q=(req.query.q||'').toLowerCase();if(!q||q.length<2)return res.json([]);
  res.json(Object.values(users).filter(u=>u.id!==req.user.id&&(u.username.includes(q)||u.displayName.toLowerCase().includes(q))).slice(0,10).map(sanitize));
});
app.get('/api/users/:id',authMiddleware,(req,res)=>{const u=users[req.params.id];if(!u)return res.status(404).json({error:'Not found'});res.json(sanitize(u));});

// ── FRIENDS
app.get('/api/friends',authMiddleware,(req,res)=>{const f=getFriends(req.user.id);const d=l=>l.map(id=>sanitize(users[id])).filter(Boolean);res.json({friends:d(f.friends),pending:d(f.pending),requests:d(f.requests)});});
app.post('/api/friends/add',authMiddleware,(req,res)=>{
  const target=Object.values(users).find(u=>u.username===(req.body.username||'').toLowerCase().replace('@',''));
  if(!target)return res.status(404).json({error:'Usuário não encontrado.'});
  if(target.id===req.user.id)return res.status(400).json({error:'Você não pode se adicionar.'});
  const myF=getFriends(req.user.id),theirF=getFriends(target.id);
  if(myF.friends.includes(target.id))return res.status(400).json({error:'Já são amigos.'});
  if(myF.pending.includes(target.id))return res.status(400).json({error:'Solicitação já enviada.'});
  if(myF.requests.includes(target.id)){myF.friends.push(target.id);myF.requests=myF.requests.filter(x=>x!==target.id);theirF.friends.push(req.user.id);theirF.pending=theirF.pending.filter(x=>x!==req.user.id);save();broadcast(target.id,{type:'FRIEND_ACCEPTED',user:sanitize(users[req.user.id])});return res.json({status:'accepted'});}
  myF.pending.push(target.id);theirF.requests.push(req.user.id);save();broadcast(target.id,{type:'FRIEND_REQUEST',user:sanitize(users[req.user.id])});res.json({status:'pending'});
});
app.post('/api/friends/accept',authMiddleware,(req,res)=>{
  const{userId}=req.body;const myF=getFriends(req.user.id),theirF=getFriends(userId);
  if(!myF.requests.includes(userId))return res.status(400).json({error:'Sem solicitação.'});
  myF.friends.push(userId);myF.requests=myF.requests.filter(x=>x!==userId);theirF.friends.push(req.user.id);theirF.pending=theirF.pending.filter(x=>x!==req.user.id);save();broadcast(userId,{type:'FRIEND_ACCEPTED',user:sanitize(users[req.user.id])});res.json({ok:true});
});
app.post('/api/friends/decline',authMiddleware,(req,res)=>{const{userId}=req.body;const myF=getFriends(req.user.id),theirF=getFriends(userId);myF.requests=myF.requests.filter(x=>x!==userId);theirF.pending=theirF.pending.filter(x=>x!==req.user.id);save();res.json({ok:true});});
app.post('/api/friends/remove',authMiddleware,(req,res)=>{const{userId}=req.body;const myF=getFriends(req.user.id),theirF=getFriends(userId);myF.friends=myF.friends.filter(x=>x!==userId);theirF.friends=theirF.friends.filter(x=>x!==req.user.id);save();broadcast(userId,{type:'FRIEND_REMOVED',userId:req.user.id});res.json({ok:true});});

// ── DMs
app.get('/api/dm/:userId',authMiddleware,(req,res)=>res.json(dms[dmKey(req.user.id,req.params.userId)]||[]));
app.post('/api/dm/:userId',authMiddleware,(req,res)=>{
  const{content,attachment}=req.body;if(!content?.trim()&&!attachment)return res.status(400).json({error:'Mensagem vazia.'});
  const target=users[req.params.userId];if(!target)return res.status(404).json({error:'Not found'});
  const key=dmKey(req.user.id,req.params.userId);if(!dms[key])dms[key]=[];
  const msg={id:uuid(),authorId:req.user.id,content:(content||'').trim(),attachment,ts:Date.now()};
  dms[key].push(msg);save();const p={type:'DM',dmKey:key,msg,from:sanitize(users[req.user.id])};broadcast(req.params.userId,p);broadcast(req.user.id,p);res.json(msg);
});
app.patch('/api/dm/:userId/:msgId',authMiddleware,(req,res)=>{
  const key=dmKey(req.user.id,req.params.userId);const msg=(dms[key]||[]).find(m=>m.id===req.params.msgId);
  if(!msg||msg.authorId!==req.user.id)return res.status(403).json({error:'Sem permissão.'});
  msg.content=req.body.content;msg.edited=true;save();const p={type:'DM_EDIT',dmKey:key,msg};broadcast(req.user.id,p);broadcast(req.params.userId,p);res.json(msg);
});
app.delete('/api/dm/:userId/:msgId',authMiddleware,(req,res)=>{
  const key=dmKey(req.user.id,req.params.userId);const before=(dms[key]||[]).length;
  dms[key]=(dms[key]||[]).filter(m=>!(m.id===req.params.msgId&&m.authorId===req.user.id));
  if(dms[key].length===before)return res.status(403).json({error:'Sem permissão.'});
  save();const p={type:'DM_DELETE',dmKey:key,msgId:req.params.msgId};broadcast(req.user.id,p);broadcast(req.params.userId,p);res.json({ok:true});
});

// ── GROUPS
app.get('/api/groups',authMiddleware,(req,res)=>res.json(Object.values(groups).filter(g=>g.members.includes(req.user.id))));
app.post('/api/groups',authMiddleware,(req,res)=>{
  const{name,memberIds}=req.body;if(!name?.trim())return res.status(400).json({error:'Nome obrigatório.'});
  const all=[...new Set([req.user.id,...(memberIds||[])])];
  const g={id:uuid(),name:name.trim(),ownerId:req.user.id,members:all,createdAt:Date.now(),color:'#6c8aff'};
  groups[g.id]=g;if(!dms[`grp_${g.id}`])dms[`grp_${g.id}`]=[];save();all.forEach(uid=>broadcast(uid,{type:'GROUP_CREATED',group:g}));res.json(g);
});
app.get('/api/groups/:id/messages',authMiddleware,(req,res)=>{const g=groups[req.params.id];if(!g||!g.members.includes(req.user.id))return res.status(403).json({error:'Sem acesso.'});res.json(dms[`grp_${g.id}`]||[]);});
app.post('/api/groups/:id/messages',authMiddleware,(req,res)=>{
  const g=groups[req.params.id];if(!g||!g.members.includes(req.user.id))return res.status(403).json({error:'Sem acesso.'});
  const{content,attachment}=req.body;if(!content?.trim()&&!attachment)return res.status(400).json({error:'Vazio.'});
  const msg={id:uuid(),authorId:req.user.id,content:(content||'').trim(),attachment,ts:Date.now()};
  const key=`grp_${g.id}`;if(!dms[key])dms[key]=[];dms[key].push(msg);save();
  const p={type:'GROUP_MSG',groupId:g.id,msg,from:sanitize(users[req.user.id])};g.members.forEach(uid=>broadcast(uid,p));res.json(msg);
});

// ── SERVERS
app.get('/api/servers',authMiddleware,(req,res)=>res.json(Object.values(servers).filter(s=>s.members?.some(m=>m.userId===req.user.id))));
app.get('/api/servers/public',authMiddleware,(req,res)=>res.json(Object.values(servers).filter(s=>s.public)));
app.post('/api/servers',authMiddleware,(req,res)=>{
  const{name,description,color,isPublic}=req.body;if(!name?.trim())return res.status(400).json({error:'Nome obrigatório.'});
  const catId=uuid();
  const s={id:uuid(),name:name.trim(),description:description||'',color:color||'#6c8aff',public:!!isPublic,icon:null,banner:null,ownerId:req.user.id,inviteCode:genCode(),members:[{userId:req.user.id,joinedAt:Date.now(),roles:[]}],roles:[],categories:[{id:catId,name:'CANAIS',position:0}],channels:[{id:uuid(),name:'geral',topic:'Canal principal',categoryId:catId,type:'text',position:0},{id:uuid(),name:'apresentações',topic:'Fale sobre você!',categoryId:catId,type:'text',position:1},{id:uuid(),name:'off-topic',topic:'Fora do assunto',categoryId:catId,type:'text',position:2}],createdAt:Date.now()};
  servers[s.id]=s;save();res.json(s);
});
app.get('/api/servers/:id',authMiddleware,(req,res)=>{const s=servers[req.params.id];if(!s)return res.status(404).json({error:'Not found'});if(!s.members?.some(m=>m.userId===req.user.id))return res.status(403).json({error:'Sem acesso.'});res.json(s);});
app.patch('/api/servers/:id',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s)return res.status(404).json({error:'Not found'});if(!hasPerm(s,req.user.id,'manage_server'))return res.status(403).json({error:'Sem permissão.'});
  const{name,description,color,isPublic}=req.body;if(name)s.name=name;if(description!==undefined)s.description=description;if(color)s.color=color;if(isPublic!==undefined)s.public=isPublic;
  save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json(s);
});
app.delete('/api/servers/:id',authMiddleware,(req,res)=>{const s=servers[req.params.id];if(!s||s.ownerId!==req.user.id)return res.status(403).json({error:'Só o dono pode deletar.'});broadcastServer(s.id,{type:'SERVER_DELETED',serverId:s.id});delete servers[s.id];save();res.json({ok:true});});
app.post('/api/servers/join/:code',authMiddleware,(req,res)=>{
  const s=Object.values(servers).find(s=>s.inviteCode===req.params.code.toUpperCase());if(!s)return res.status(404).json({error:'Convite inválido.'});
  if(s.members?.find(m=>m.userId===req.user.id&&m.banned))return res.status(403).json({error:'Você está banido.'});
  if(s.members?.some(m=>m.userId===req.user.id))return res.json(s);
  s.members.push({userId:req.user.id,joinedAt:Date.now(),roles:[]});save();broadcastServer(s.id,{type:'MEMBER_JOIN',serverId:s.id,user:sanitize(users[req.user.id])});res.json(s);
});
app.post('/api/servers/:id/leave',authMiddleware,(req,res)=>{const s=servers[req.params.id];if(!s)return res.status(404).json({error:'Not found'});if(s.ownerId===req.user.id)return res.status(400).json({error:'Dono não pode sair.'});s.members=s.members.filter(m=>m.userId!==req.user.id);save();res.json({ok:true});});
app.post('/api/servers/:id/invite',authMiddleware,(req,res)=>{const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_server'))return res.status(403).json({error:'Sem permissão.'});s.inviteCode=genCode();save();res.json({inviteCode:s.inviteCode});});

// ── CATEGORIES
app.post('/api/servers/:id/categories',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_channels'))return res.status(403).json({error:'Sem permissão.'});
  const cat={id:uuid(),name:(req.body.name||'NOVA CATEGORIA').toUpperCase(),position:(s.categories||[]).length};
  if(!s.categories)s.categories=[];s.categories.push(cat);save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json(cat);
});
app.patch('/api/servers/:id/categories/:catId',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_channels'))return res.status(403).json({error:'Sem permissão.'});
  const cat=s.categories?.find(c=>c.id===req.params.catId);if(!cat)return res.status(404).json({error:'Not found'});
  if(req.body.name)cat.name=req.body.name;if(req.body.position!==undefined)cat.position=req.body.position;
  save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json(cat);
});
app.delete('/api/servers/:id/categories/:catId',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_channels'))return res.status(403).json({error:'Sem permissão.'});
  s.categories=(s.categories||[]).filter(c=>c.id!==req.params.catId);
  const first=s.categories[0];if(first)(s.channels||[]).forEach(ch=>{if(ch.categoryId===req.params.catId)ch.categoryId=first.id;});
  save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json({ok:true});
});
app.post('/api/servers/:id/categories/reorder',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_channels'))return res.status(403).json({error:'Sem permissão.'});
  (req.body.order||[]).forEach(({id,position})=>{const c=s.categories?.find(x=>x.id===id);if(c)c.position=position;});
  save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json({ok:true});
});

// ── CHANNELS
app.post('/api/servers/:id/channels',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_channels'))return res.status(403).json({error:'Sem permissão.'});
  const{name,topic,categoryId,type,position}=req.body;if(!name?.trim())return res.status(400).json({error:'Nome obrigatório.'});
  const ch={id:uuid(),name:name.trim().toLowerCase().replace(/\s+/g,'-'),topic:topic||'',categoryId:categoryId||(s.categories?.[0]?.id||null),type:['text','voice','topic'].includes(type)?type:'text',position:position||(s.channels||[]).length};
  if(!s.channels)s.channels=[];s.channels.push(ch);save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json(ch);
});
app.patch('/api/servers/:id/channels/:chId',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_channels'))return res.status(403).json({error:'Sem permissão.'});
  const ch=s.channels?.find(c=>c.id===req.params.chId);if(!ch)return res.status(404).json({error:'Not found'});
  if(req.body.name)ch.name=req.body.name.trim().toLowerCase().replace(/\s+/g,'-');if(req.body.topic!==undefined)ch.topic=req.body.topic;if(req.body.categoryId)ch.categoryId=req.body.categoryId;if(req.body.position!==undefined)ch.position=req.body.position;
  save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json(ch);
});
app.delete('/api/servers/:id/channels/:chId',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_channels'))return res.status(403).json({error:'Sem permissão.'});
  if((s.channels||[]).length<=1)return res.status(400).json({error:'Mínimo 1 canal.'});
  s.channels=s.channels.filter(c=>c.id!==req.params.chId);save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json({ok:true});
});
app.post('/api/servers/:id/channels/reorder',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_channels'))return res.status(403).json({error:'Sem permissão.'});
  (req.body.order||[]).forEach(({id,position,categoryId})=>{const ch=s.channels?.find(c=>c.id===id);if(ch){if(position!==undefined)ch.position=position;if(categoryId)ch.categoryId=categoryId;}});
  save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json({ok:true});
});

// ── MESSAGES
app.get('/api/servers/:id/channels/:chId/messages',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s||!s.members?.some(m=>m.userId===req.user.id))return res.status(403).json({error:'Sem acesso.'});
  const key=`${req.params.id}_${req.params.chId}`;res.json((msgs[key]||[]).slice(-parseInt(req.query.limit)||100));
});
app.post('/api/servers/:id/channels/:chId/messages',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s)return res.status(404).json({error:'Not found'});
  const member=s.members?.find(m=>m.userId===req.user.id);if(!member||member.banned)return res.status(403).json({error:'Sem acesso.'});
  if(member.mutedUntil&&member.mutedUntil>Date.now())return res.status(403).json({error:'Silenciado.'});
  const{content,attachment}=req.body;if(!content?.trim()&&!attachment)return res.status(400).json({error:'Vazio.'});
  // Check channel send permissions
  const ch=s.channels?.find(c=>c.id===req.params.chId);
  if(ch?.settings?.sendRoles?.length){
    const memberRoles=(s.members?.find(m=>m.userId===req.user.id)?.roles||[]);
    if(s.ownerId!==req.user.id&&!memberRoles.some(r=>ch.settings.sendRoles.includes(r)))
      return res.status(403).json({error:'Sem permissão para enviar neste canal.'});
  }
  // AutoMod
  if(content?.trim()){
    const amErr=checkAutomod(s,member,content.trim(),req.params.chId);
    if(amErr)return res.status(403).json({error:amErr});
  }
  // SlowMode
  if(ch?.settings?.slowMode>0){
    const smKey=`sm_${req.user.id}_${req.params.chId}`;
    const last=global[smKey]||0;
    const wait=ch.settings.slowMode*1000-(Date.now()-last);
    if(wait>0)return res.status(429).json({error:`Aguarde ${Math.ceil(wait/1000)}s para enviar outra mensagem.`});
    global[smKey]=Date.now();
  }
  const u=users[req.user.id];const key=`${req.params.id}_${req.params.chId}`;if(!msgs[key])msgs[key]=[];
  const msg={id:uuid(),authorId:req.user.id,content:(content||'').trim(),attachment,ts:Date.now(),authorName:u?.displayName,authorColor:u?.color,authorAvatar:u?.avatar};
  msgs[key].push(msg);save();broadcastServer(req.params.id,{type:'MSG',serverId:req.params.id,channelId:req.params.chId,msg});res.json(msg);
});
app.patch('/api/servers/:id/channels/:chId/messages/:msgId',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s)return res.status(404).json({error:'Not found'});
  const key=`${req.params.id}_${req.params.chId}`;const msg=(msgs[key]||[]).find(m=>m.id===req.params.msgId);if(!msg)return res.status(404).json({error:'Not found'});
  if(msg.authorId!==req.user.id&&!hasPerm(s,req.user.id,'manage_messages'))return res.status(403).json({error:'Sem permissão.'});
  if(msg.authorId===req.user.id){msg.content=req.body.content;msg.edited=true;}
  save();broadcastServer(req.params.id,{type:'MSG_EDIT',serverId:req.params.id,channelId:req.params.chId,msg});res.json(msg);
});
app.delete('/api/servers/:id/channels/:chId/messages/:msgId',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s)return res.status(404).json({error:'Not found'});
  const key=`${req.params.id}_${req.params.chId}`;const msg=(msgs[key]||[]).find(m=>m.id===req.params.msgId);if(!msg)return res.status(404).json({error:'Not found'});
  if(msg.authorId!==req.user.id&&!hasPerm(s,req.user.id,'manage_messages'))return res.status(403).json({error:'Sem permissão.'});
  msgs[key]=msgs[key].filter(m=>m.id!==req.params.msgId);save();broadcastServer(req.params.id,{type:'MSG_DELETE',serverId:req.params.id,channelId:req.params.chId,msgId:req.params.msgId});res.json({ok:true});
});

// ── MEMBERS/ROLES/MODERATION
app.get('/api/servers/:id/members',authMiddleware,(req,res)=>{const s=servers[req.params.id];if(!s||!s.members?.some(m=>m.userId===req.user.id))return res.status(403).json({error:'Sem acesso.'});res.json((s.members||[]).map(m=>({...m,user:sanitize(users[m.userId])})).filter(m=>m.user));});
app.patch('/api/servers/:id/members/:uid',authMiddleware,(req,res)=>{
  const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_members'))return res.status(403).json({error:'Sem permissão.'});
  const member=s.members?.find(m=>m.userId===req.params.uid);if(!member)return res.status(404).json({error:'Not found'});
  const{roles,mutedUntil,muteReason,banned,banReason,kick}=req.body;
  if(roles!==undefined)member.roles=roles;if(mutedUntil!==undefined)member.mutedUntil=mutedUntil;if(muteReason!==undefined)member.muteReason=muteReason;if(banned!==undefined)member.banned=banned;if(banReason!==undefined)member.banReason=banReason;
  if(kick){s.members=s.members.filter(m=>m.userId!==req.params.uid);save();broadcast(req.params.uid,{type:'KICKED',serverId:s.id});return res.json({ok:true});}
  save();broadcastServer(s.id,{type:'MEMBER_UPDATE',serverId:s.id,member});res.json(member);
});
app.post('/api/servers/:id/roles',authMiddleware,(req,res)=>{const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_roles'))return res.status(403).json({error:'Sem permissão.'});const role={id:uuid(),name:req.body.name||'Cargo',color:req.body.color||'#6c8aff',permissions:req.body.permissions||[],position:(s.roles||[]).length};if(!s.roles)s.roles=[];s.roles.push(role);save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json(role);});
app.patch('/api/servers/:id/roles/:roleId',authMiddleware,(req,res)=>{const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_roles'))return res.status(403).json({error:'Sem permissão.'});const role=s.roles?.find(r=>r.id===req.params.roleId);if(!role)return res.status(404).json({error:'Not found'});Object.assign(role,req.body);save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json(role);});
app.delete('/api/servers/:id/roles/:roleId',authMiddleware,(req,res)=>{const s=servers[req.params.id];if(!s||!hasPerm(s,req.user.id,'manage_roles'))return res.status(403).json({error:'Sem permissão.'});s.roles=(s.roles||[]).filter(r=>r.id!==req.params.roleId);(s.members||[]).forEach(m=>{m.roles=(m.roles||[]).filter(r=>r!==req.params.roleId);});save();broadcastServer(s.id,{type:'SERVER_UPDATE',server:s});res.json({ok:true});});

// ── VOICE participants
const voiceRooms={};
app.get('/api/voice/:roomId/participants',authMiddleware,(req,res)=>{const r=voiceRooms[req.params.roomId];res.json(r?[...r].map(uid=>sanitize(users[uid])).filter(Boolean):[]);});

// ── ADMIN
app.post('/api/admin/auth',(req,res)=>{if(req.body.password===ADMIN_PASS){const t=jwt.sign({admin:true},JWT_SECRET,{expiresIn:'2h'});res.json({token:t});}else res.status(401).json({error:'Senha incorreta.'});});
app.get('/api/admin/stats',adminAuth,(req,res)=>{res.json({users:Object.keys(users).length,servers:Object.keys(servers).length,messages:Object.values(msgs).reduce((a,b)=>a+b.length,0),dms:Object.values(dms).reduce((a,b)=>a+b.length,0),onlineUsers:[...clients.entries()].filter(([,s])=>s.size>0).length,groups:Object.keys(groups).length,uptime:Math.floor(process.uptime()),memory:process.memoryUsage(),nodeVersion:process.version});});
app.get('/api/admin/users',adminAuth,(req,res)=>{res.json(Object.values(users).map(u=>({...sanitize(u),serverCount:Object.values(servers).filter(s=>s.members?.some(m=>m.userId===u.id)).length})));});
app.delete('/api/admin/users/:id',adminAuth,(req,res)=>{const u=users[req.params.id];if(!u)return res.status(404).json({error:'Not found'});Object.values(servers).forEach(s=>{s.members=(s.members||[]).filter(m=>m.userId!==u.id);});delete users[u.id];delete friends[u.id];save();broadcast(u.id,{type:'ADMIN_KICK'});res.json({ok:true});});
app.get('/api/admin/servers',adminAuth,(req,res)=>{res.json(Object.values(servers).map(s=>({...s,memberCount:(s.members||[]).length})));});
app.delete('/api/admin/servers/:id',adminAuth,(req,res)=>{const s=servers[req.params.id];if(!s)return res.status(404).json({error:'Not found'});broadcastServer(s.id,{type:'SERVER_DELETED',serverId:s.id});delete servers[s.id];save();res.json({ok:true});});
app.post('/api/admin/broadcast',adminAuth,(req,res)=>{const{message}=req.body;if(!message)return res.status(400).json({error:'Vazio.'});const p={type:'ADMIN_BROADCAST',message,ts:Date.now()};const str=JSON.stringify(p);clients.forEach(conns=>conns.forEach(ws=>{if(ws.readyState===WebSocket.OPEN)ws.send(str);}));res.json({ok:true,sent:clients.size});});

// ── FOLLOWERS
let followers = readDB('followers'); // { userId: { following:[uid,...], followers:[uid,...] } }
function getFollowerData(uid){ if(!followers[uid]) followers[uid]={following:[],followers:[]}; return followers[uid]; }
app.get('/api/users/:id/followers',authMiddleware,(req,res)=>{
  const f=getFollowerData(req.params.id);
  res.json({followers:f.followers.map(id=>sanitize(users[id])).filter(Boolean),following:f.following.map(id=>sanitize(users[id])).filter(Boolean),isFollowing:f.followers.includes(req.user.id)});
});
app.post('/api/users/:id/follow',authMiddleware,(req,res)=>{
  if(req.params.id===req.user.id)return res.status(400).json({error:'Não pode seguir a si mesmo.'});
  const myF=getFollowerData(req.user.id),theirF=getFollowerData(req.params.id);
  if(myF.following.includes(req.params.id)){
    myF.following=myF.following.filter(x=>x!==req.params.id);
    theirF.followers=theirF.followers.filter(x=>x!==req.user.id);
    save(); return res.json({following:false,count:theirF.followers.length});
  }
  myF.following.push(req.params.id); theirF.followers.push(req.user.id); save();
  broadcast(req.params.id,{type:'NEW_FOLLOWER',user:sanitize(users[req.user.id])});
  res.json({following:true,count:theirF.followers.length});
});

// ── REACTIONS
app.post('/api/servers/:id/channels/:chId/messages/:msgId/react',authMiddleware,(req,res)=>{
  const s=servers[req.params.id]; if(!s||!s.members?.some(m=>m.userId===req.user.id)) return res.status(403).json({error:'Sem acesso.'});
  const {emoji}=req.body; if(!emoji) return res.status(400).json({error:'Emoji obrigatório.'});
  const key=`${req.params.id}_${req.params.chId}`;
  const msg=(msgs[key]||[]).find(m=>m.id===req.params.msgId); if(!msg) return res.status(404).json({error:'Not found'});
  if(!msg.reactions) msg.reactions={};
  if(!msg.reactions[emoji]) msg.reactions[emoji]=[];
  const idx=msg.reactions[emoji].indexOf(req.user.id);
  if(idx>=0) msg.reactions[emoji].splice(idx,1); else msg.reactions[emoji].push(req.user.id);
  if(!msg.reactions[emoji].length) delete msg.reactions[emoji];
  save();
  broadcastServer(req.params.id,{type:'REACTION',serverId:req.params.id,channelId:req.params.chId,msgId:req.params.msgId,reactions:msg.reactions});
  res.json(msg.reactions);
});
app.post('/api/dm/:userId/messages/:msgId/react',authMiddleware,(req,res)=>{
  const {emoji}=req.body; if(!emoji) return res.status(400).json({error:'Emoji obrigatório.'});
  const key=dmKey(req.user.id,req.params.userId);
  const msg=(dms[key]||[]).find(m=>m.id===req.params.msgId); if(!msg) return res.status(404).json({error:'Not found'});
  if(!msg.reactions) msg.reactions={};
  if(!msg.reactions[emoji]) msg.reactions[emoji]=[];
  const idx=msg.reactions[emoji].indexOf(req.user.id);
  if(idx>=0) msg.reactions[emoji].splice(idx,1); else msg.reactions[emoji].push(req.user.id);
  if(!msg.reactions[emoji].length) delete msg.reactions[emoji];
  save();
  const p={type:'DM_REACTION',dmKey:key,msgId:req.params.msgId,reactions:msg.reactions};
  broadcast(req.user.id,p); broadcast(req.params.userId,p);
  res.json(msg.reactions);
});

// ── POLLS
app.post('/api/servers/:id/channels/:chId/polls',authMiddleware,(req,res)=>{
  const s=servers[req.params.id]; if(!s) return res.status(404).json({error:'Not found'});
  const member=s.members?.find(m=>m.userId===req.user.id);
  if(!member||member.banned) return res.status(403).json({error:'Sem acesso.'});
  if(member.mutedUntil&&member.mutedUntil>Date.now()) return res.status(403).json({error:'Silenciado.'});
  // check channel poll perm
  const ch=s.channels?.find(c=>c.id===req.params.chId);
  if(ch?.settings?.allowPolls===false) return res.status(403).json({error:'Enquetes desabilitadas neste canal.'});
  const {question,options,multiChoice}=req.body;
  if(!question||!options||options.length<2) return res.status(400).json({error:'Pergunta e pelo menos 2 opções obrigatórias.'});
  const poll={id:uuid(),type:'poll',question,options:options.map((o,i)=>({id:i,text:o,votes:[]})),multiChoice:!!multiChoice,authorId:req.user.id,ts:Date.now()};
  const u=users[req.user.id];
  const msg={id:uuid(),authorId:req.user.id,content:'',poll,ts:Date.now(),authorName:u?.displayName,authorColor:u?.color,authorAvatar:u?.avatar};
  const key=`${req.params.id}_${req.params.chId}`;
  if(!msgs[key]) msgs[key]=[];
  msgs[key].push(msg); save();
  broadcastServer(req.params.id,{type:'MSG',serverId:req.params.id,channelId:req.params.chId,msg});
  res.json(msg);
});
app.post('/api/servers/:id/channels/:chId/polls/:msgId/vote',authMiddleware,(req,res)=>{
  const s=servers[req.params.id]; if(!s||!s.members?.some(m=>m.userId===req.user.id)) return res.status(403).json({error:'Sem acesso.'});
  const key=`${req.params.id}_${req.params.chId}`;
  const msg=(msgs[key]||[]).find(m=>m.id===req.params.msgId); if(!msg||!msg.poll) return res.status(404).json({error:'Not found'});
  const {optionId}=req.body;
  if(!msg.poll.multiChoice) msg.poll.options.forEach(o=>{ o.votes=o.votes.filter(v=>v!==req.user.id); });
  const opt=msg.poll.options.find(o=>o.id===optionId);
  if(!opt) return res.status(400).json({error:'Opção inválida.'});
  if(opt.votes.includes(req.user.id)) opt.votes=opt.votes.filter(v=>v!==req.user.id);
  else opt.votes.push(req.user.id);
  save();
  broadcastServer(req.params.id,{type:'POLL_UPDATE',serverId:req.params.id,channelId:req.params.chId,msgId:req.params.msgId,poll:msg.poll});
  res.json(msg.poll);
});

// ── CHANNEL SETTINGS
app.get('/api/servers/:id/channels/:chId/settings',authMiddleware,(req,res)=>{
  const s=servers[req.params.id]; if(!s||!hasPerm(s,req.user.id,'manage_channels')) return res.status(403).json({error:'Sem permissão.'});
  const ch=s.channels?.find(c=>c.id===req.params.chId); if(!ch) return res.status(404).json({error:'Not found'});
  res.json(ch.settings||{});
});
app.patch('/api/servers/:id/channels/:chId/settings',authMiddleware,(req,res)=>{
  const s=servers[req.params.id]; if(!s||!hasPerm(s,req.user.id,'manage_channels')) return res.status(403).json({error:'Sem permissão.'});
  const ch=s.channels?.find(c=>c.id===req.params.chId); if(!ch) return res.status(404).json({error:'Not found'});
  if(!ch.settings) ch.settings={};
  // Merge settings: slowMode, nsfw, allowPolls, viewRoles, sendRoles, viewUsers, sendUsers, voiceSpeakRoles, voiceCamRoles
  Object.assign(ch.settings, req.body);
  save(); broadcastServer(s.id,{type:'SERVER_UPDATE',server:s}); res.json(ch.settings);
});

// ── AUTOMOD
app.get('/api/servers/:id/automod',authMiddleware,(req,res)=>{
  const s=servers[req.params.id]; if(!s||!hasPerm(s,req.user.id,'manage_server')) return res.status(403).json({error:'Sem permissão.'});
  res.json(s.automod||{enabled:false,antiSpam:{enabled:true,maxMessages:5,window:5000},antiFlood:{enabled:true,maxChars:2000},blockedWords:[],antiLinks:false,antiCaps:{enabled:false,threshold:70}});
});
app.patch('/api/servers/:id/automod',authMiddleware,(req,res)=>{
  const s=servers[req.params.id]; if(!s||!hasPerm(s,req.user.id,'manage_server')) return res.status(403).json({error:'Sem permissão.'});
  s.automod={...(s.automod||{}), ...req.body};
  save(); broadcastServer(s.id,{type:'SERVER_UPDATE',server:s}); res.json(s.automod);
});

// ── ADMIN: BADGES & TAGS
app.post('/api/admin/badges',adminAuth,(req,res)=>{
  const {name,symbol,type,color}=req.body; if(!name) return res.status(400).json({error:'Nome obrigatório.'});
  if(!global.badges) global.badges={};
  const id=uuid();
  global.badges[id]={id,name,symbol:symbol||'✓',type:type||'verified',color:color||'#6c8aff',createdAt:Date.now()};
  writeDB('badges',global.badges);
  res.json(global.badges[id]);
});
app.get('/api/admin/badges',adminAuth,(req,res)=>{
  if(!global.badges) global.badges=readDB('badges')||{};
  res.json(Object.values(global.badges));
});
app.delete('/api/admin/badges/:id',adminAuth,(req,res)=>{
  if(!global.badges) global.badges=readDB('badges')||{};
  delete global.badges[req.params.id]; writeDB('badges',global.badges);
  res.json({ok:true});
});
app.post('/api/admin/users/:id/badge',adminAuth,(req,res)=>{
  const u=users[req.params.id]; if(!u) return res.status(404).json({error:'Not found'});
  const {badgeId,remove}=req.body;
  if(!u.badges) u.badges=[];
  if(remove) u.badges=u.badges.filter(b=>b!==badgeId);
  else if(!u.badges.includes(badgeId)) u.badges.push(badgeId);
  save(); res.json(sanitize(u));
});
// Load badges on boot
global.badges = readDB('badges')||{};

// ── AUTOMOD ENFORCEMENT (check on each message post) ──
// Injected into message post handler via middleware-like check
const spamTracker={}; // userId_channelKey -> [{ts}]
function checkAutomod(s,member,content,channelId){
  const am=s.automod; if(!am||!am.enabled) return null;
  const key=`${member.userId}_${s.id}_${channelId}`;
  // Anti-spam
  if(am.antiSpam?.enabled){
    if(!spamTracker[key]) spamTracker[key]=[];
    const now=Date.now(); const window=am.antiSpam.window||5000;
    spamTracker[key]=spamTracker[key].filter(t=>now-t<window);
    spamTracker[key].push(now);
    if(spamTracker[key].length>=(am.antiSpam.maxMessages||5)) return 'Anti-spam: muitas mensagens em pouco tempo.';
  }
  // Anti-flood
  if(am.antiFlood?.enabled && content.length>(am.antiFlood.maxChars||2000)) return 'Anti-flood: mensagem muito longa.';
  // Anti-caps
  if(am.antiCaps?.enabled && content.length>10){
    const upper=(content.match(/[A-Z]/g)||[]).length;
    if(upper/content.length*100>=am.antiCaps.threshold) return 'Anti-caps: muitas maiúsculas.';
  }
  // Blocked words
  if(am.blockedWords?.length){
    const lower=content.toLowerCase();
    if(am.blockedWords.some(w=>lower.includes(w.toLowerCase()))) return 'Mensagem bloqueada pelo AutoMod.';
  }
  // Anti-links
  if(am.antiLinks && /https?:\/\/|www\./i.test(content)) return 'Anti-links: links não permitidos.';
  return null;
}

// ── SPA
app.get('*',(req,res,next)=>{if(req.path.startsWith('/api/')||req.path.startsWith('/uploads/'))return next();res.setHeader('Content-Type','text/html; charset=utf-8');res.sendFile(path.join(PUBLIC_DIR,'index.html'),(e)=>{if(e)next(e);});});

// ── WS
const httpServer=http.createServer(app);
const wss=new WebSocket.Server({server:httpServer});
const clients=new Map();

function broadcast(userId,data){const c=clients.get(userId);if(!c)return;const str=JSON.stringify(data);c.forEach(ws=>{if(ws.readyState===WebSocket.OPEN)ws.send(str);});}
function broadcastServer(serverId,data){const s=servers[serverId];if(!s)return;(s.members||[]).forEach(m=>broadcast(m.userId,data));}
function broadcastVoiceRoom(roomId,data){const r=voiceRooms[roomId];if(!r)return;r.forEach(uid=>broadcast(uid,data));}

wss.on('connection',(ws)=>{
  let userId=null;
  ws.on('message',raw=>{
    let msg;try{msg=JSON.parse(raw);}catch{return;}
    if(msg.type==='AUTH'){
      try{const p=jwt.verify(msg.token,JWT_SECRET);userId=p.id;if(!clients.has(userId))clients.set(userId,new Set());clients.get(userId).add(ws);ws.send(JSON.stringify({type:'AUTH_OK'}));if(users[userId]){users[userId].status='online';getFriends(userId).friends.forEach(fid=>broadcast(fid,{type:'PRESENCE',userId,status:'online'}));}}
      catch{ws.send(JSON.stringify({type:'AUTH_ERR'}));}
      return;
    }
    if(!userId)return;
    if(msg.type==='TYPING'){const{serverId,channelId,dmUserId,groupId}=msg;const user=sanitize(users[userId]);if(serverId&&channelId)broadcastServer(serverId,{type:'TYPING',serverId,channelId,user});else if(dmUserId)broadcast(dmUserId,{type:'TYPING',dmUserId:userId,user});else if(groupId){const g=groups[groupId];if(g)g.members.forEach(uid=>{if(uid!==userId)broadcast(uid,{type:'TYPING',groupId,user});});}return;}
    if(msg.type==='VOICE_JOIN'){const{roomId}=msg;if(!voiceRooms[roomId])voiceRooms[roomId]=new Set();voiceRooms[roomId].add(userId);voiceRooms[roomId].forEach(uid=>{if(uid!==userId)broadcast(uid,{type:'VOICE_USER_JOIN',roomId,userId,user:sanitize(users[userId])});});ws.send(JSON.stringify({type:'VOICE_JOINED',roomId,participants:[...voiceRooms[roomId]].filter(uid=>uid!==userId).map(uid=>sanitize(users[uid])).filter(Boolean)}));return;}
    if(msg.type==='VOICE_LEAVE'){const{roomId}=msg;if(voiceRooms[roomId]){voiceRooms[roomId].delete(userId);if(voiceRooms[roomId].size===0)delete voiceRooms[roomId];}broadcastVoiceRoom(msg.roomId,{type:'VOICE_USER_LEAVE',roomId:msg.roomId,userId});return;}
    if(['VOICE_OFFER','VOICE_ANSWER','VOICE_ICE'].includes(msg.type)){broadcast(msg.targetUserId,{...msg,fromUserId:userId});return;}
  });
  ws.on('close',()=>{
    if(!userId)return;const c=clients.get(userId);if(c){c.delete(ws);if(c.size===0){clients.delete(userId);if(users[userId]){users[userId].status='offline';getFriends(userId).friends.forEach(fid=>broadcast(fid,{type:'PRESENCE',userId,status:'offline'}));}Object.entries(voiceRooms).forEach(([roomId,set])=>{if(set.has(userId)){set.delete(userId);broadcastVoiceRoom(roomId,{type:'VOICE_USER_LEAVE',roomId,userId});}});}}
  });
});

function startServer(port){
  httpServer.listen(port,()=>{console.log(`\n🌙 LunarX em http://localhost:${port}\n   Admin: pressione F2 x3 no app\n`);});
  httpServer.on('error',err=>{if(err.code==='EADDRINUSE'){console.warn(`⚠️  Porta ${port} ocupada, tentando ${port+1}...`);httpServer.close();startServer(port+1);}else{console.error(err);process.exit(1);}});
}
startServer(parseInt(PORT,10));
['SIGINT','SIGTERM'].forEach(sig=>process.on(sig,()=>{save();console.log('\n✅ Salvo. Encerrando.');process.exit(0);}));
