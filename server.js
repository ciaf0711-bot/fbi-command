const express=require("express"),crypto=require("crypto"),fs=require("fs"),path=require("path");
const {Pool}=require("pg");
const app=express();app.set("trust proxy",1);app.use(express.json({limit:"22mb"}));
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_URL?.includes("localhost")?false:{rejectUnauthorized:false}});
const upload=process.env.UPLOAD_DIR||path.join(__dirname,"uploads");fs.mkdirSync(upload,{recursive:true});
const levels={TRAINEE:1,SPECIAL_AGENT:2,SUPERVISOR:3,DEPARTMENT_HEAD:4,DEPUTY_DIRECTOR:5,DIRECTOR:6,OWNER:7};
const owner=String(process.env.OWNER_USER||"").trim().toLowerCase();
const hash=p=>{let s=crypto.randomBytes(16).toString("hex");return s+":"+crypto.scryptSync(p,s,64).toString("hex")};
const verify=(p,h)=>{try{let [s,k]=h.split(":");let b=Buffer.from(k,"hex"),d=crypto.scryptSync(p,s,64);return b.length===d.length&&crypto.timingSafeEqual(b,d)}catch{return false}};
const tokenHash=t=>crypto.createHash("sha256").update(t).digest("hex");
const q=(s,a=[])=>pool.query(s,a);
const asyncRoute=f=>(req,res,next)=>Promise.resolve(f(req,res,next)).catch(next);

async function init(){
await q(`
CREATE TABLE IF NOT EXISTS nc_users(
id SERIAL PRIMARY KEY,
username TEXT UNIQUE NOT NULL,
full_name TEXT NOT NULL DEFAULT 'Agent',
password_hash TEXT NOT NULL,
role TEXT NOT NULL DEFAULT 'SPECIAL_AGENT',
verified BOOLEAN DEFAULT TRUE,
status TEXT DEFAULT 'ACTIVE',
badge_number TEXT,
agent_code TEXT,
division TEXT DEFAULT 'General Command',
duty_status TEXT DEFAULT 'OFF_DUTY',
avatar_url TEXT,
created_at TIMESTAMPTZ DEFAULT NOW(),
updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nc_sessions(
id SERIAL PRIMARY KEY,
user_id INTEGER REFERENCES nc_users(id) ON DELETE CASCADE,
token_hash TEXT UNIQUE NOT NULL,
expires_at TIMESTAMPTZ NOT NULL,
created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nc_login_history(
id SERIAL PRIMARY KEY,
username TEXT NOT NULL,
success BOOLEAN NOT NULL,
ip_address TEXT,
created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nc_cases(
id SERIAL PRIMARY KEY,
case_number TEXT UNIQUE NOT NULL,
title TEXT NOT NULL,
investigator_id INTEGER REFERENCES nc_users(id),
division TEXT DEFAULT 'Investigation Division',
details TEXT,
related_persons TEXT,
notes TEXT,
status TEXT DEFAULT 'OPEN',
created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nc_reports(
id SERIAL PRIMARY KEY,
report_number TEXT UNIQUE NOT NULL,
title TEXT NOT NULL,
author_id INTEGER REFERENCES nc_users(id),
division TEXT DEFAULT 'Reports Center',
report_type TEXT DEFAULT 'Incident Report',
details TEXT,
related_persons TEXT,
notes TEXT,
status TEXT DEFAULT 'PENDING REVIEW',
created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nc_tasks(
id SERIAL PRIMARY KEY,
title TEXT NOT NULL,
description TEXT,
assigned_to INTEGER REFERENCES nc_users(id),
assigned_by INTEGER REFERENCES nc_users(id),
division TEXT,
priority TEXT DEFAULT 'MEDIUM',
due_date TIMESTAMPTZ,
status TEXT DEFAULT 'NEW',
notes TEXT,
created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nc_equipment(
id SERIAL PRIMARY KEY,
asset_code TEXT UNIQUE NOT NULL,
name TEXT NOT NULL,
description TEXT,
category TEXT NOT NULL,
image_url TEXT,
division TEXT,
assigned_to INTEGER REFERENCES nc_users(id),
status TEXT DEFAULT 'AVAILABLE',
issued_at TIMESTAMPTZ,
returned_at TIMESTAMPTZ,
created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nc_records(
id SERIAL PRIMARY KEY,
record_code TEXT UNIQUE NOT NULL,
category TEXT NOT NULL,
subject_name TEXT NOT NULL,
summary TEXT,
status TEXT DEFAULT 'ACTIVE',
created_by INTEGER REFERENCES nc_users(id),
created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nc_field_ops(
id SERIAL PRIMARY KEY,
op_code TEXT UNIQUE NOT NULL,
sector TEXT NOT NULL,
lead_agent TEXT,
objective TEXT,
status TEXT DEFAULT 'ACTIVE',
created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nc_radio_messages(
id SERIAL PRIMARY KEY,
channel TEXT NOT NULL,
sender_username TEXT NOT NULL,
message TEXT NOT NULL,
created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nc_agency_links(
id SERIAL PRIMARY KEY,
sector TEXT NOT NULL,
priority TEXT DEFAULT 'HIGH',
sender_username TEXT NOT NULL,
message TEXT NOT NULL,
status TEXT DEFAULT 'DISPATCHED',
created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nc_attachments(
id SERIAL PRIMARY KEY,
entity_type TEXT NOT NULL,
entity_id TEXT,
file_name TEXT NOT NULL,
mime_type TEXT NOT NULL,
file_size BIGINT DEFAULT 0,
storage_path TEXT NOT NULL,
uploaded_by INTEGER REFERENCES nc_users(id),
created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS nc_emergency_alerts(
id SERIAL PRIMARY KEY,
triggered_by INTEGER REFERENCES nc_users(id),
triggered_by_name TEXT NOT NULL,
triggered_by_role TEXT DEFAULT 'DEPARTMENT_HEAD',
location_label TEXT DEFAULT 'Sector Unknown',
lat DOUBLE PRECISION,
lng DOUBLE PRECISION,
message TEXT NOT NULL,
started_at TIMESTAMPTZ DEFAULT NOW(),
expires_at TIMESTAMPTZ NOT NULL,
stopped_at TIMESTAMPTZ,
stopped_by INTEGER REFERENCES nc_users(id)
);
`);

if(owner&&process.env.OWNER_PASS){
const r=await q("SELECT id FROM nc_users WHERE lower(username)=$1",[owner]);

if(!r.rowCount){
await q(
"INSERT INTO nc_users(username,full_name,password_hash,role) VALUES($1,$2,$3,'OWNER')",
[owner,"National Owner",hash(process.env.OWNER_PASS)]
);
}else{
await q(
"UPDATE nc_users SET role='OWNER',status='ACTIVE' WHERE id=$1",
[r.rows[0].id]
);
}
}
}

const auth=asyncRoute(async(req,res,next)=>{
const m=(req.headers.cookie||"").match(/(?:^|; )nc_session=([^;]+)/);

if(!m)return res.status(401).json({error:"سجل الدخول"});

const r=await q(
"SELECT u.* FROM nc_sessions s JOIN nc_users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>NOW() AND u.status='ACTIVE'",
[tokenHash(m[1])]
);

if(!r.rowCount)return res.status(401).json({error:"انتهت الجلسة"});

req.user=r.rows[0];
next();
});

const onlyOwner=(req,res,next)=>
req.user.role==="OWNER"&&req.user.username.toLowerCase()===owner
?next()
:res.status(403).json({error:"للأونر فقط"});

const leader=(req,res,next)=>
levels[req.user.role]>=4
?next()
:res.status(403).json({error:"صلاحية القيادة مطلوبة"});

const clean=(v,n=4000)=>String(v||"").trim().slice(0,n);

const code=p=>p+"-"+crypto.randomBytes(5).toString("hex").toUpperCase();

app.post("/api/auth/login",asyncRoute(async(req,res)=>{
let u=clean(req.body.username,80).toLowerCase();

let r=await q(
"SELECT * FROM nc_users WHERE lower(username)=$1",[u]
);

let x=r.rows[0];

let ok=x&&verify(
String(req.body.password||""),
x.password_hash
)&&x.status==="ACTIVE";

await q(
"INSERT INTO nc_login_history(username,success,ip_address) VALUES($1,$2,$3)",
[u||"unknown",!!ok,req.ip]
);

if(!ok)return res.status(401).json({
error:"بيانات الدخول غير صحيحة"
});

let t=crypto.randomBytes(32).toString("hex");

await q(
"INSERT INTO nc_sessions(user_id,token_hash,expires_at) VALUES($1,$2,NOW()+interval '7 days')",
[x.id,tokenHash(t)]
);

res.cookie("nc_session",t,{
httpOnly:true,
secure:req.secure,
sameSite:"lax",
maxAge:604800000,
path:"/"
}).json({ok:true});
}));

app.post("/api/auth/logout",auth,asyncRoute(async(req,res)=>{
let m=req.headers.cookie.match(/nc_session=([^;]+)/);

if(m)await q(
"DELETE FROM nc_sessions WHERE token_hash=$1",
[tokenHash(m[1])]
);

res.clearCookie("nc_session",{path:"/"}).json({ok:true});
}));

app.get("/api/auth/me",auth,(req,res)=>res.json({
id:req.user.id,
username:req.user.username,
full_name:req.user.full_name,
role:req.user.role,
duty_status:req.user.duty_status
}));

const tables={
directory:"nc_users",
investigation:"nc_cases",
reports:"nc_reports",
tasks:"nc_tasks",
equipment:"nc_equipment",
records:"nc_records",
field:"nc_field_ops",
comms:"nc_radio_messages",
agency:"nc_agency_links",
files:"nc_attachments",
security:"nc_login_history"
};

app.get("/api/:section",auth,asyncRoute(async(req,res,next)=>{
let t=tables[req.params.section];

if(!t)return next();

if(req.params.section==="security"&&levels[req.user.role]<4)
return res.status(403).json({error:"صلاحية القيادة مطلوبة"});

let cols=req.params.section==="directory"
?"id,username,full_name,role,division,duty_status,badge_number,agent_code"
:req.params.section==="files"
?"id,file_name,mime_type,file_size,entity_type,entity_id,created_at"
:"*";

let r=await q(
"SELECT "+cols+" FROM "+t+" ORDER BY id DESC LIMIT 100"
);

res.json({rows:r.rows});
}));

app.patch("/api/directory/duty",auth,asyncRoute(async(req,res)=>{
let s=req.body.duty_status==="ON_DUTY"
?"ON_DUTY":"OFF_DUTY";

await q(
"UPDATE nc_users SET duty_status=$1 WHERE id=$2",
[s,req.user.id]
);

res.json({ok:true});
}));

const inserts={
investigation:[
"nc_cases",
["case_number","title","investigator_id","details","related_persons"],
(b,u)=>[
code("CASE"),
clean(b.title),
u.id,
clean(b.details),
clean(b.related_persons)
]
],

reports:[
"nc_reports",
["report_number","title","author_id","report_type","details"],
(b,u)=>[
code("RPT"),
clean(b.title),
u.id,
clean(b.report_type),
clean(b.details)
]
],

tasks:[
"nc_tasks",
["title","description","assigned_to","assigned_by","priority"],
(b,u)=>[
clean(b.title),
clean(b.description),
Number(b.assigned_to)||null,
u.id,
clean(b.priority)||"MEDIUM"
]
],

equipment:[
"nc_equipment",
["asset_code","name","description","category","image_url","division"],
b=>[
code("EQ"),
clean(b.name),
clean(b.description),
clean(b.category)||"General",
clean(b.image_url),
clean(b.division)
]
],

records:[
"nc_records",
["record_code","category","subject_name","summary","created_by"],
(b,u)=>[
code("REC"),
clean(b.category)||"GENERAL",
clean(b.subject_name),
clean(b.summary),
u.id
]
],

field:[
"nc_field_ops",
["op_code","sector","lead_agent","objective"],
(b,u)=>[
code("OP"),
clean(b.sector),
u.username,
clean(b.objective)
]
],

comms:[
"nc_radio_messages",
["channel","sender_username","message"],
(b,u)=>[
"GENERAL",
u.username,
clean(b.message,300)
]
],

agency:[
"nc_agency_links",
["sector","priority","sender_username","message"],
(b,u)=>[
clean(b.sector),
clean(b.priority)||"NORMAL",
u.username,
clean(b.message,400)
]
]
};

app.post("/api/:section",auth,asyncRoute(async(req,res,next)=>{
let s=req.params.section,c=inserts[s];

if(!c)return next();

if(
s==="equipment"&&
(req.user.role!=="OWNER"||
req.user.username.toLowerCase()!==owner)
)return res.status(403).json({error:"للأونر فقط"});

let values=c[2](req.body,req.user);

if(!values.some(v=>typeof v==="string"&&v.trim()))
return res.status(400).json({error:"أدخل البيانات"});

let r=await q(
"INSERT INTO "+c[0]+"("+c[1].join(",")+") VALUES("+values.map((_,i)=>"$"+(i+1)).join(",")+") RETURNING *",
values
);

res.status(201).json(r.rows[0]);
}));

app.patch("/api/equipment/:id",auth,onlyOwner,asyncRoute(async(req,res)=>{
let status=clean(req.body.status);

if(!["AVAILABLE","ISSUED","MAINTENANCE"].includes(status))
return res.status(400).json({error:"حالة غير صحيحة"});

let r=await q(
"UPDATE nc_equipment SET status=$1,assigned_to=$2,issued_at=CASE WHEN $1='ISSUED' THEN NOW() ELSE issued_at END,returned_at=CASE WHEN $1='AVAILABLE' THEN NOW() ELSE returned_at END WHERE id=$3 RETURNING *",
[
status,
status==="ISSUED"?Number(req.body.assigned_to)||null:null,
req.params.id
]
);

res.json(r.rows[0]||{});
}));

app.patch("/api/reports/:id/status",auth,asyncRoute(async(req,res)=>{
if(levels[req.user.role]<3)return res.status(403).end();

let s=clean(req.body.status);

if(![
"PENDING REVIEW",
"UNDER REVIEW",
"APPROVED",
"REJECTED",
"ARCHIVED"
].includes(s))return res.status(400).end();

let r=await q(
"UPDATE nc_reports SET status=$1 WHERE id=$2 RETURNING *",
[s,req.params.id]
);

res.json(r.rows[0]||{});
}));

app.post("/api/files/upload",auth,asyncRoute(async(req,res)=>{
let b=req.body;

let raw=String(b.base64_data||"").split(",").pop();

let buf=Buffer.from(raw,"base64");

if(!buf.length||buf.length>15*1024*1024)
return res.status(400).json({
error:"الملف غير صالح أو أكبر من 15MB"
});

let name=path.basename(clean(b.file_name,180));

let saved=crypto.randomBytes(20).toString("hex");

fs.writeFileSync(path.join(upload,saved),buf);

let r=await q(
"INSERT INTO nc_attachments(entity_type,entity_id,file_name,mime_type,file_size,storage_path,uploaded_by) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id,file_name",
[
clean(b.entity_type)||"GENERAL",
clean(b.entity_id),
name,
clean(b.mime_type)||"application/octet-stream",
buf.length,
saved,
req.user.id
]
);

res.status(201).json(r.rows[0]);
}));

app.get("/api/files/:id/raw",auth,asyncRoute(async(req,res)=>{
let r=await q(
"SELECT * FROM nc_attachments WHERE id=$1",
[req.params.id]
);

let f=r.rows[0];

if(!f)return res.sendStatus(404);

res.setHeader("X-Content-Type-Options","nosniff");

res.download(
path.join(upload,path.basename(f.storage_path)),
f.file_name
);
}));

const clients=new Set();

function broadcast(data){
for(const r of clients)
r.write("data: "+JSON.stringify(data)+"\n\n");
}

app.get("/api/emergency/stream",auth,asyncRoute(async(req,res)=>{
res.set({
"Content-Type":"text/event-stream",
"Cache-Control":"no-cache, no-transform",
"X-Accel-Buffering":"no"
});

res.flushHeaders();

clients.add(res);

let r=await q(
"SELECT * FROM nc_emergency_alerts WHERE stopped_at IS NULL AND expires_at>NOW() ORDER BY id DESC LIMIT 1"
);

res.write(
"data: "+JSON.stringify({active:r.rows[0]||null})+"\n\n"
);

let timer=setInterval(
()=>res.write(": ping\n\n"),15000
);

req.on("close",()=>{
clearInterval(timer);
clients.delete(res);
});
}));

app.post("/api/emergency/trigger",auth,leader,asyncRoute(async(req,res)=>{
let m=clean(req.body.message,300);

if(!m)return res.status(400).json({
error:"أدخل نص التنبيه"
});

let r=await q(
"INSERT INTO nc_emergency_alerts(triggered_by,triggered_by_name,triggered_by_role,location_label,message,expires_at) VALUES($1,$2,$3,$4,$5,NOW()+interval '10 minutes') RETURNING *",
[
req.user.id,
req.user.full_name,
req.user.role,
clean(req.body.location_label)||req.user.division||"General Command",
m
]
);

broadcast({active:r.rows[0]});

res.json(r.rows[0]);
}));

app.post("/api/emergency/stop",auth,leader,asyncRoute(async(req,res)=>{
await q(
"UPDATE nc_emergency_alerts SET stopped_at=NOW(),stopped_by=$1 WHERE stopped_at IS NULL AND expires_at>NOW()",
[req.user.id]
);

broadcast({active:null});

res.json({ok:true});
}));

const page=`<!doctype html>
<html lang="ar" dir="rtl">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">

<title>FBI COMMAND | FICTIONAL RP</title>

<style>
*{box-sizing:border-box}
body{margin:0;background:#070707;color:#eee;font:15px system-ui}
button,input,textarea,select{font:inherit;padding:11px;border:1px solid #343434;background:#151515;color:white;border-radius:8px}
button{cursor:pointer;background:#222}
button:hover{border-color:#e33749}
input,textarea,select{width:100%}
textarea{min-height:85px}
header{padding:18px;border-bottom:1px solid #333;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
header strong{margin-left:auto;color:#ff5364}
#login{max-width:400px;margin:12vh auto;padding:25px}
#login input{margin:6px 0}
#app{display:none}
aside{width:240px;padding:12px;position:fixed;top:65px;bottom:0;overflow:auto;border-left:1px solid #333}
aside button{width:100%;text-align:right;margin:3px 0}
main{margin-right:240px;padding:20px}
.panel{background:#101010;border:1px solid #292929;border-radius:14px;padding:18px;margin-bottom:15px}
form.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px}
form.grid textarea{grid-column:1/-1}
.scroll{overflow:auto}
table{border-collapse:collapse;width:100%;margin-top:15px}
td,th{padding:12px;text-align:right;border-bottom:1px solid #292929;min-width:100px}
th{color:#ff6677}
#emergency{display:none;position:fixed;inset:0;background:#35080b;z-index:10;padding:20px;place-items:center;text-align:center}
#emergency .panel{max-width:650px;width:100%;border-color:red}
#timer{font-size:48px;color:#ffcc66}
#msg{color:#ff6677}
small{color:#aaa}
@media(max-width:700px){
aside{position:static;width:100%;max-height:200px}
main{margin:0;padding:12px}
header{padding:10px}
}
</style>

<body>

<section id="login" class="panel">
<h1>FBI COMMAND</h1>
<small>FICTIONAL ROLEPLAY • SECURE ACCESS</small>

<form id="lf">
<input name="username" placeholder="Username" required>
<input name="password" type="password" placeholder="Password" required>
<button>تسجيل الدخول</button>
</form>

<p id="msg"></p>
</section>

<div id="app">

<header>
<strong>FBI COMMAND / RP</strong>
<span id="me"></span>

<button id="enable">🔔 تفعيل الصوت والإشعارات</button>
<button id="panic" hidden>🚨 تنبيه عام</button>
<button id="logout">خروج</button>
</header>

<aside id="nav"></aside>
<main id="view"></main>

</div>

<div id="emergency">
<div class="panel">

<h1>🚨 تنبيه عام</h1>

<p id="alertText"></p>
<p id="timer"></p>

<button id="sound">تشغيل الصوت</button>
<button id="mute">كتم</button>
<button id="stop" hidden>إيقاف التنبيه</button>

</div>
</div>

<script>

const api=async(u,o={})=>{
let r=await fetch(u,{
credentials:"same-origin",
headers:{"Content-Type":"application/json"},
...o
});

let d=await r.json().catch(()=>({}));

if(!r.ok)throw Error(d.error||"حدث خطأ");

return d;
};

const esc=v=>String(v??"").replace(
/[&<>"']/g,
c=>({
"&":"&amp;",
"<":"&lt;",
">":"&gt;",
'"':"&quot;",
"'":"&#39;"
}[c])
);

let me,
section="directory",
ctx,
osc,
timer,
current,
muted=false;

const defs={

directory:[
"الأعضاء",
"دليل الأعضاء وحالة الخدمة",
[]
],

investigation:[
"القضايا والتحقيقات",
"فتح ملفات خيالية وإضافة تفاصيل",
[
"title:عنوان القضية",
"related_persons:الأطراف",
"details:التفاصيل"
]
],

reports:[
"التقارير",
"إرسال التقارير ومراجعتها",
[
"title:العنوان",
"report_type:النوع",
"details:التفاصيل"
]
],

tasks:[
"المهام",
"توزيع المهام ومتابعتها",
[
"title:المهمة",
"description:الوصف",
"assigned_to:رقم العضو",
"priority:الأولوية"
]
],

equipment:[
"العتاد والمخزون",
"مخزون إداري خيالي — إدارة الأونر فقط",
[
"name:الاسم",
"category:الفئة",
"division:الجهة",
"image_url:رابط الصورة",
"description:الوصف"
]
],

records:[
"السجلات",
"حفظ السجلات",
[
"category:الفئة",
"subject_name:الاسم",
"summary:الملخص"
]
],

field:[
"العمليات",
"متابعة الأنشطة الخيالية",
[
"sector:القطاع",
"objective:الوصف"
]
],

comms:[
"الرسائل",
"رسائل داخلية",
["message:الرسالة"]
],

agency:[
"التنسيق",
"مراسلات القطاعات داخل الموقع فقط",
[
"sector:القطاع",
"priority:الأولوية",
"message:الرسالة"
]
],

files:[
"الملفات والتسجيلات",
"رفع مستندات وتسجيلات",
[]
],

security:[
"الأمان",
"سجل الدخول للقيادة",
[]
]

};

function audio(){

if(muted)return;

let C=window.AudioContext||window.webkitAudioContext;

if(!C)return;

ctx=ctx||new C();

ctx.resume().catch(()=>{});

if(osc)return;

osc=ctx.createOscillator();

let g=ctx.createGain();

g.gain.value=.08;

osc.connect(g);
g.connect(ctx.destination);
osc.start();

let up=true;

timer=setInterval(()=>{
if(osc){
osc.frequency.setTargetAtTime(
up?850:450,
ctx.currentTime,
.12
);
up=!up;
}
},450);

}

function silence(){

clearInterval(timer);

timer=null;

if(osc){
osc.stop();
osc.disconnect();
osc=null;
}

}

enable.onclick=async()=>{

muted=false;

let C=window.AudioContext||window.webkitAudioContext;

if(C){
ctx=ctx||new C();
await ctx.resume().catch(()=>{});
}

if("Notification"in window)
await Notification.requestPermission().catch(()=>{});

enable.textContent="🔔 حالة الإشعارات: "+
("Notification"in window
?Notification.permission
:"غير مدعومة");

if(current)audio();

};

sound.onclick=()=>{
muted=false;
audio();
};

mute.onclick=()=>{
muted=true;
silence();
};

function alertView(a){

if(!a){
current=null;
silence();
emergency.style.display="none";
return;
}

let fresh=!current||current.id!==a.id;

current=a;

emergency.style.display="grid";

alertText.textContent=
a.message+" — "+a.location_label;

if(fresh){

muted=false;

if(
"Notification"in window&&
Notification.permission==="granted"
)try{

new Notification("FBI COMMAND • RP",{
body:a.message
});

}catch{}

audio();

}

clearInterval(window.countdown);

function tick(){

let s=Math.max(
0,
Math.ceil(
(new Date(a.expires_at)-Date.now())/1000
)
);

document.getElementById("timer").textContent=
Math.floor(s/60)+":"+
String(s%60).padStart(2,"0");

if(!s)alertView(null);

}

tick();

window.countdown=setInterval(tick,1000);

}

const fields=a=>a.map(x=>{

let [n,p]=x.split(":");

return '<input name="'+n+'" placeholder="'+p+'">';

}).join("");

async function render(s){

section=s;

let d=defs[s];

view.innerHTML=
'<div class="panel"><h2>'+
d[0]+'</h2><small>'+
d[1]+'</small></div>';

try{

let data=await api("/api/"+s);

let rows=data.rows||[];

let can=s!=="equipment"||(me.role==="OWNER");

if(d[2].length&&can)

view.innerHTML+=
'<form class="panel grid" id="edit">'+
fields(d[2])+
'<button>حفظ</button></form>';

if(s==="directory")

view.innerHTML+=
'<button id="duty">تبديل حالة الخدمة</button>';

if(s==="files")

view.innerHTML+=
'<div class="panel">'+
'<input type="file" id="file">'+
'<input id="caseId" placeholder="رقم القضية الاختياري">'+
'<button id="upload">رفع الملف</button>'+
'<small> التسجيلات والصور والمستندات حتى 15MB</small>'+
'</div>';

let columns={

directory:[
"id","full_name","role","division","duty_status"
],

investigation:[
"case_number","title","details","status"
],

reports:[
"report_number","title","details","status"
],

tasks:[
"id","title","description","assigned_to","status"
],

equipment:[
"asset_code","name","category","description","division","status"
],

records:[
"record_code","subject_name","summary","status"
],

field:[
"op_code","sector","objective","status"
],

comms:[
"sender_username","message"
],

agency:[
"sector","sender_username","message"
],

files:[
"file_name","entity_type","entity_id"
],

security:[
"username","success","created_at"
]

}[s];

view.innerHTML+=

'<div class="panel scroll"><table><thead><tr>'+

columns.map(c=>'<th>'+esc(c)+'</th>').join("")+

'<th>إجراء</th></tr></thead><tbody>'+

rows.map(r=>

'<tr>'+

columns.map(c=>'<td>'+esc(r[c])+'</td>').join("")+

'<td>'+(

s==="files"

?'<a href="/api/files/'+r.id+'/raw">فتح</a>'

:s==="reports"&&[
"OWNER","DIRECTOR","DEPUTY_DIRECTOR",
"DEPARTMENT_HEAD","SUPERVISOR"
].includes(me.role)

?'<button data-review="'+r.id+'">اعتماد</button>'

:s==="equipment"&&me.role==="OWNER"

?'<button data-eq="'+r.id+'">تحديث</button>'

:'—'

)+'</td></tr>'

).join("")+

'</tbody></table></div>';

let f=document.getElementById("edit");

if(f)f.onsubmit=async e=>{

e.preventDefault();

try{

await api("/api/"+s,{
method:"POST",
body:JSON.stringify(
Object.fromEntries(new FormData(f))
)
});

render(s);

}catch(e){
alert(e.message);
}

};

if(s==="directory")

duty.onclick=async()=>{

await api("/api/directory/duty",{
method:"PATCH",
body:JSON.stringify({
duty_status:me.duty_status==="ON_DUTY"
?"OFF_DUTY":"ON_DUTY"
})
});

me=await api("/api/auth/me");

render(s);

};

if(s==="files")

upload.onclick=()=>{

let f=file.files[0];

if(!f)return;

let reader=new FileReader();

reader.onload=async()=>{

try{

await api("/api/files/upload",{

method:"POST",

body:JSON.stringify({

file_name:f.name,
mime_type:f.type,
base64_data:reader.result,
entity_type:caseId.value?"CASE":"GENERAL",
entity_id:caseId.value

})

});

render(s);

}catch(e){

alert(e.message);

}

};

reader.readAsDataURL(f);

};

document.querySelectorAll("[data-review]").forEach(b=>

b.onclick=async()=>{

await api(
"/api/reports/"+b.dataset.review+"/status",

{

method:"PATCH",

body:JSON.stringify({
status:"APPROVED"
})

}

);

render(s);

}

);

document.querySelectorAll("[data-eq]").forEach(b=>

b.onclick=async()=>{

let status=prompt(
"AVAILABLE / ISSUED / MAINTENANCE"
);

if(!status)return;

let assigned_to=status==="ISSUED"
?prompt("رقم العضو المستلم")
:null;

try{

await api(
"/api/equipment/"+b.dataset.eq,

{

method:"PATCH",

body:JSON.stringify({
status,
assigned_to
})

}

);

render(s);

}catch(e){

alert(e.message);

}

}

);

}catch(e){

view.innerHTML+=
'<p id="msg">'+esc(e.message)+'</p>';

}

}

async function boot(){

me=await api("/api/auth/me");

login.style.display="none";

app.style.display="block";

document.getElementById("me").textContent=
me.full_name+" • "+me.role;

let lead=[
"OWNER",
"DIRECTOR",
"DEPUTY_DIRECTOR",
"DEPARTMENT_HEAD"
].includes(me.role);

panic.hidden=!lead;
stop.hidden=!lead;

nav.innerHTML=Object.entries(defs).map(

([k,v])=>

'<button data-s="'+k+'">'+v[0]+'</button>'

).join("");

nav.onclick=e=>{

if(e.target.dataset.s)
render(e.target.dataset.s);

};

render(section);

let es=new EventSource("/api/emergency/stream");

es.onmessage=e=>

alertView(JSON.parse(e.data).active);

es.onerror=()=>{

enable.title="انقطع الاتصال؛ سيعاد تلقائياً";

};

}

lf.onsubmit=async e=>{

e.preventDefault();

try{

await api("/api/auth/login",{

method:"POST",

body:JSON.stringify(
Object.fromEntries(new FormData(lf))
)

});

boot();

}catch(e){

msg.textContent=e.message;

}

};

logout.onclick=async()=>{

await api("/api/auth/logout",{

method:"POST"

});

location.reload();

};

panic.onclick=async()=>{

let m=prompt("نص التنبيه الخيالي");

if(!m)return;

try{

await api("/api/emergency/trigger",{

method:"POST",

body:JSON.stringify({message:m})

});

}catch(e){

alert(e.message);

}

};

stop.onclick=async()=>{

await api("/api/emergency/stop",{

method:"POST"

});

alertView(null);

};

boot().catch(()=>{});

</script>
</body>
</html>`;

app.get("/",(req,res)=>

res.type("html").send(page)

);

app.get("/overview",auth,(req,res)=>

res.redirect("/")

);

app.get("/api/health",(req,res)=>

res.json({

status:"online",

system:"FBI COMMAND — FICTIONAL RP"

})

);

app.use((err,req,res,next)=>{

console.error(err);

if(!res.headersSent)

res.status(500).json({

error:"خطأ في الخادم"

});

});

init()

.then(()=>

app.listen(

process.env.PORT||3000,

()=>console.log("FBI COMMAND online")

)

)

.catch(e=>{

console.error(e);

process.exit(1);

});
