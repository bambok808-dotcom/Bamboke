const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const nodemailer = require("nodemailer");

const app = express();
app.use(express.json({limit:"32kb"}));
app.use(express.urlencoded({extended:false}));
app.use(express.static(path.join(__dirname,"public")));

const PORT = process.env.PORT || 3000;
const ADMIN_USER = process.env.ADMIN_USER || "admin";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD;
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || "bamboke@maill.ru";
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname,"data");
const EVENTS_FILE = path.join(DATA_DIR,"events.jsonl");
const SESSION_SECRET = process.env.SESSION_SECRET;

if (!ADMIN_PASSWORD || !SESSION_SECRET) {
  console.error("Set ADMIN_PASSWORD and SESSION_SECRET environment variables.");
  process.exit(1);
}
fs.mkdirSync(DATA_DIR,{recursive:true});

function safeEqual(a,b) {
  const x=Buffer.from(String(a)); const y=Buffer.from(String(b));
  return x.length===y.length && crypto.timingSafeEqual(x,y);
}
function sign(value) {
  return crypto.createHmac("sha256",SESSION_SECRET).update(value).digest("hex");
}
function cookie(req,name) {
  const raw=req.headers.cookie||"";
  const item=raw.split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="));
  return item ? decodeURIComponent(item.slice(name.length+1)) : "";
}
function authed(req) {
  const token=cookie(req,"nova_admin");
  if (!token) return false;
  const parts=token.split(".");
  if(parts.length!==2) return false;
  const [payload,mac]=parts;
  if(!safeEqual(mac,sign(payload))) return false;
  try {
    const data=JSON.parse(Buffer.from(payload,"base64url").toString());
    return data.exp>Date.now();
  } catch { return false; }
}
function requireAuth(req,res,next) {
  if(!authed(req)) return res.status(401).json({error:"Требуется вход"});
  next();
}
function readEvents() {
  try {
    return fs.readFileSync(EVENTS_FILE,"utf8").split(/\r?\n/).filter(Boolean)
      .map(line=>{try{return JSON.parse(line)}catch{return null}}).filter(Boolean);
  } catch { return []; }
}
function addEvent(event) {
  fs.appendFileSync(EVENTS_FILE,JSON.stringify(event)+"\n");
}
function stats() {
  const events=readEvents().filter(e=>["survey","weather_error","app_error","feedback"].includes(e.type));
  const today=new Date().toISOString().slice(0,10);
  const recent=events.filter(e=>(e.timestamp||"").slice(0,10)===today);
  const types={}; const cities={}; const sections={};
  for(const e of events) {
    types[e.type]=(types[e.type]||0)+1;
    if(e.city) cities[e.city]=(cities[e.city]||0)+1;
    if(e.section) sections[e.section]=(sections[e.section]||0)+1;
  }
  const last7=Array.from({length:7},(_,i)=>{
    const d=new Date(); d.setDate(d.getDate()-(6-i));
    const key=d.toISOString().slice(0,10);
    return {date:key,count:events.filter(e=>(e.timestamp||"").slice(0,10)===key).length};
  });
  return {total:events.length,today:recent.length,types,cities,sections,last7,
    recent:events.slice(-30).reverse()};
}

app.post("/api/events",(req,res)=>{
  const allowed=new Set(["weather_error","app_error","feedback","survey"]);
  const type=String(req.body.type||"");
  if(!allowed.has(type)) return res.status(400).json({error:"Неизвестный тип события"});
  const clean=(v,max)=>typeof v==="string"?v.trim().slice(0,max):"";
  const event={
    type,
    timestamp:new Date().toISOString(),
    city:clean(req.body.city,80),
    country:clean(req.body.country,80),
    section:clean(req.body.section,60),
    value:clean(req.body.value,1000),
    question:clean(req.body.question,200),
    answer:clean(req.body.answer,200),
    device:clean(req.body.device,100),
    installId:clean(req.body.installId,80),
    androidVersion:clean(req.body.androidVersion,40),
    appVersion:clean(req.body.appVersion,40),
    details:clean(req.body.details,1500),
    consent:typeof req.body.consent==="boolean"?req.body.consent:null
  };
  addEvent(event);
  sendNotice(event).catch(err=>console.error("Mail error:",err.message));
  res.json({ok:true});
});

async function sendNotice(event) {
  if(event.type !== "feedback") return;
  if(!ADMIN_EMAIL || !process.env.SMTP_USER || !process.env.SMTP_PASSWORD) return;
  const transport=nodemailer.createTransport({
    host:process.env.SMTP_HOST||"smtp.mail.ru",
    port:Number(process.env.SMTP_PORT||465),
    secure:Number(process.env.SMTP_PORT||465)===465,
    auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASSWORD}
  });
  await transport.sendMail({
    from:process.env.MAIL_FROM||process.env.SMTP_USER,
    to:ADMIN_EMAIL,
    subject:"NOVA WEATHER: "+event.type,
    text:JSON.stringify(event,null,2)
  });
}

app.post("/admin/login",(req,res)=>{
  const user=String(req.body.username||"");
  const pass=String(req.body.password||"");
  if(!safeEqual(user,ADMIN_USER)||!safeEqual(pass,ADMIN_PASSWORD))
    return res.status(401).json({error:"Неверный логин или пароль"});
  const payload=Buffer.from(JSON.stringify({exp:Date.now()+8*60*60*1000})).toString("base64url");
  const token=payload+"."+sign(payload);
  res.setHeader("Set-Cookie",`nova_admin=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${process.env.NODE_ENV==="production"?"; Secure":""}`);
  res.json({ok:true});
});
app.post("/admin/logout",(req,res)=>{
  res.setHeader("Set-Cookie","nova_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
  res.json({ok:true});
});
app.get("/admin/stats",requireAuth,(req,res)=>res.json(stats()));
app.get("/admin/config-status",requireAuth,(req,res)=>res.json({
  emailConfigured:!!(ADMIN_EMAIL&&process.env.SMTP_USER&&process.env.SMTP_PASSWORD),
  dataFile:!!fs.existsSync(EVENTS_FILE)
}));
app.get("/health",(req,res)=>res.json({ok:true,service:"NOVA WEATHER"}));

app.listen(PORT,()=>console.log("NOVA ADMIN server listening on "+PORT));
