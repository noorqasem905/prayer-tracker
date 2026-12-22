'use strict';
// متابع الطاعات: خادم بلا اعتماديات خارجية (Node >= 22.13: node:http + node:sqlite + crypto)
const http=require('node:http'),fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {DatabaseSync}=require('node:sqlite');
const PORT=+process.env.PORT||3000,DB_FILE=process.env.DB_FILE||path.join(__dirname,'data.db');
const db=new DatabaseSync(DB_FILE);
db.exec('PRAGMA journal_mode=WAL;PRAGMA foreign_keys=ON;');
db.exec(fs.readFileSync(path.join(__dirname,'schema.sql'),'utf8'));

// ---------- أدوات ----------
const all=(s,...p)=>db.prepare(s).all(...p),one=(s,...p)=>db.prepare(s).get(...p),run=(s,...p)=>db.prepare(s).run(...p);
const tx=fn=>{db.exec('BEGIN');try{const r=fn();db.exec('COMMIT');return r}catch(e){db.exec('ROLLBACK');throw e}};
class HttpError extends Error{constructor(s,m){super(m);this.status=s}}
const fail=(s,m)=>{throw new HttpError(s,m)};
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
const hashPw=pw=>{const salt=crypto.randomBytes(16);return`scrypt$${salt.toString('hex')}$${crypto.scryptSync(pw,salt,64).toString('hex')}`};
const checkPw=(pw,h)=>{const[,s,k]=h.split('$');return crypto.timingSafeEqual(crypto.scryptSync(pw,Buffer.from(s,'hex'),64),Buffer.from(k,'hex'))};
const DUMMY=hashPw('dummy-password');
const ISO=/^\d{4}-\d{2}-\d{2}$/,P=['fajr','dhuhr','asr','maghrib','isha'];
const PRAYERS=[['fajr','الفجر'],['dhuhr','الظهر'],['asr','العصر'],['maghrib','المغرب'],['isha','العشاء']].map(([id,name])=>({id,name}));
const validDay=d=>typeof d==='string'&&ISO.test(d)&&new Date(d+'T00:00:00Z').toISOString().slice(0,10)===d;
const addDays=(d,n)=>new Date(Date.parse(d+'T00:00:00Z')+n*864e5).toISOString().slice(0,10);
const today=()=>{const d=new Date();return`${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`};
const range=(a,b)=>{const o=[];for(let d=a;d<=b&&o.length<366;d=addDays(d,1))o.push(d);return o};
const int=v=>{const n=Number(v);return Number.isInteger(n)&&n>0?n:null};

// ---------- الإعدادات والأيام ----------
if(!one('SELECT 1 FROM settings'))run('INSERT INTO settings VALUES(1,?,?,1)',addDays(today(),-3),addDays(today(),3));
if(!one('SELECT 1 FROM users')){
  const u=process.env.ADMIN_USER||'admin',p=process.env.ADMIN_PASS||crypto.randomBytes(6).toString('hex');
  run('INSERT INTO users(username,password_hash,role,display_name,created_at) VALUES(?,?,?,?,?)',u,hashPw(p),'supervisor','المشرف',Date.now());
  console.log(`\n>> تم إنشاء حساب المشرف الأول\n   المستخدم: ${u}\n   كلمة المرور: ${p}\n   (غيّرها فوراً من لوحة المشرف)\n`);
}
const settings=()=>{const r=one('SELECT start_date s,end_date e,fajr_enabled f FROM settings WHERE id=1');return{startDate:r.s,endDate:r.e,fajrEnabled:!!r.f}};
const disabledDays=()=>all('SELECT day FROM disabled_days ORDER BY day').map(r=>r.day);
const enabledDates=()=>{const s=settings(),off=new Set(disabledDays());return range(s.startDate,s.endDate).filter(d=>!off.has(d))};
const activePrayers=()=>PRAYERS.filter(p=>p.id!=='fajr'||settings().fajrEnabled);

// ---------- المصادقة والصلاحيات ----------
function auth(req){
  const m=/(?:^|;\s*)sid=([a-f0-9]{64})/.exec(req.headers.cookie||'');if(!m)return null;
  return one('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1',sha(m[1]),Date.now())||null;
}
const needUser=u=>u||fail(401,'يجب تسجيل الدخول');
const needSup=u=>{needUser(u);if(u.role!=='supervisor')fail(403,'هذه العملية للمشرف فقط')};
const owns=(u,sid)=>u.role==='supervisor'||!!one('SELECT 1 FROM parent_students WHERE parent_id=? AND student_id=?',u.id,sid);
function studentFor(u,v){
  const id=int(v);if(!id)fail(400,'معرّف الطالب غير صالح');
  if(!one('SELECT 1 FROM students WHERE id=?',id))fail(404,'الطالب غير موجود');
  if(!owns(u,id))fail(403,'ليس لديك صلاحية على هذا الطالب');return id;
}
const visibleStudents=u=>u.role==='supervisor'?all('SELECT id,name FROM students ORDER BY id'):all('SELECT s.id,s.name FROM students s JOIN parent_students ps ON ps.student_id=s.id WHERE ps.parent_id=? ORDER BY s.id',u.id);
const pubUser=u=>({id:u.id,username:u.username,displayName:u.display_name,role:u.role});
const attempts=new Map();
function throttle(ip){const n=Date.now(),a=attempts.get(ip)||{c:0,t:n+9e5};if(n>a.t){a.c=0;a.t=n+9e5}a.c++;attempts.set(ip,a);if(a.c>10)fail(429,'محاولات كثيرة. حاول بعد 15 دقيقة.')}

// ---------- السجلات ----------
const toApi=r=>r&&{prayers:Object.fromEntries(P.map(p=>[p,r[p]])),athkar:{morning:r.athkar_morning==null?null:!!r.athkar_morning,evening:r.athkar_evening==null?null:!!r.athkar_evening},birr:r.birr,note:r.note,updatedAt:new Date(r.updated_at).toISOString()};
function cleanRecord(b){
  if(!b||typeof b!=='object')fail(400,'سجل غير صالح');
  const pr=b.prayers||{},at=b.athkar||{},o={};
  for(const p of P){const v=pr[p]??null;if(v!==null&&!['mosque','home','missed'].includes(v))fail(400,'قيمة صلاة غير صحيحة');o[p]=v}
  for(const k of['morning','evening']){const v=at[k]??null;if(v!==null&&typeof v!=='boolean')fail(400,'قيمة ذكر غير صحيحة');o['athkar_'+k]=v===null?null:+v}
  const bi=b.birr??null;if(bi!==null&&!['done','reminder'].includes(bi))fail(400,'قيمة بر الوالدين غير صحيحة');
  o.birr=bi;o.note=typeof b.note==='string'?b.note.trim().slice(0,500):'';return o;
}
function upsert(sid,day,r,uid){
  run(`INSERT INTO records(student_id,day,fajr,dhuhr,asr,maghrib,isha,athkar_morning,athkar_evening,birr,note,updated_by,updated_at)
   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(student_id,day) DO UPDATE SET fajr=excluded.fajr,dhuhr=excluded.dhuhr,asr=excluded.asr,
   maghrib=excluded.maghrib,isha=excluded.isha,athkar_morning=excluded.athkar_morning,athkar_evening=excluded.athkar_evening,
   birr=excluded.birr,note=excluded.note,updated_by=excluded.updated_by,updated_at=excluded.updated_at`,
   sid,day,r.fajr,r.dhuhr,r.asr,r.maghrib,r.isha,r.athkar_morning,r.athkar_evening,r.birr,r.note,uid,Date.now());
}

// ---------- الإحصائيات (كلها في الخادم) ----------
function computeStats(u,qs){
  const period=['daily','weekly','monthly'].includes(qs.get('period'))?qs.get('period'):'daily';
  const days=enabledDates(),act=activePrayers(),per=act.length+3,students=visibleStudents(u);
  let ref=qs.get('ref')||'';
  if(!days.includes(ref))ref=days.includes(today())?today():(days[0]||'');
  const dates=!ref?[]:period==='daily'?[ref]:period==='weekly'?days.filter(d=>d>addDays(ref,-7)&&d<=ref):days.filter(d=>d.slice(0,7)===ref.slice(0,7));
  const byKey=new Map();
  if(dates.length)for(const r of all(`SELECT * FROM records WHERE day IN(${dates.map(()=>'?').join(',')})`,...dates))byKey.set(r.student_id+'|'+r.day,r);
  const done=r=>!r?0:act.filter(p=>r[p.id]==='mosque'||r[p.id]==='home').length+(r.athkar_morning===1)+(r.athkar_evening===1)+(r.birr==='done');
  let rows=students.map(s=>{
    const a={id:s.id,name:s.name,mosque:0,home:0,missed:0,athkar:0,birr:0};let d=0;
    for(const day of dates){const r=byKey.get(s.id+'|'+day);if(!r)continue;
      for(const p of act){if(r[p.id]==='mosque')a.mosque++;else if(r[p.id]==='home')a.home++;else if(r[p.id]==='missed')a.missed++}
      a.athkar+=(r.athkar_morning===1)+(r.athkar_evening===1);a.birr+=r.birr==='done';d+=done(r)}
    a.pct=dates.length?Math.round(d/(dates.length*per)*100):0;
    a.rec=period==='daily'?toApi(byKey.get(s.id+'|'+dates[0])):null;return a});
  rows.forEach(r=>r.rank=1+rows.filter(x=>x.pct>r.pct).length);
  const n=rows.length,tot=n*dates.length,sum=k=>rows.reduce((a,r)=>a+r[k],0),pc=(v,t)=>t?Math.round(v/t*100):0;
  const cards={avg:n?Math.round(rows.reduce((a,r)=>a+r.pct,0)/n):0,mosque:sum('mosque'),home:sum('home'),missed:sum('missed'),athkarPct:pc(sum('athkar'),tot*2),birrPct:pc(sum('birr'),tot)};
  const chartDays=dates.map(d=>({d,p:pc(students.reduce((a,s)=>a+done(byKey.get(s.id+'|'+d)),0),n*per)}));
  const term=(qs.get('q')||'').trim().toLowerCase();
  rows=rows.filter(r=>!term||r.name.toLowerCase().includes(term));
  rows.sort(qs.get('sort')==='name'?(a,b)=>a.name.localeCompare(b.name,'ar'):(a,b)=>b.pct-a.pct||a.name.localeCompare(b.name,'ar'));
  return{period,ref,dates,days:dates.length,act,enabledDates:days,cards,rows,chart:{students:rows.map(r=>({l:r.name,p:r.pct})),days:chartDays}};
}
const csvCell=v=>{let s=String(v??'');if(/^[=+\-@\t\r]/.test(s))s="'"+s;return'"'+s.replace(/"/g,'""')+'"'};
function statsCsv(st){
  const T={mosque:'المسجد',home:'البيت',missed:'فائتة'},yn=v=>v===true?'تم':v===false?'لم يتم':'',daily=st.period==='daily';
  const head=daily?['الترتيب','الطالب',...st.act.map(p=>p.name),'أذكار الصباح','أذكار المساء','بر الوالدين','الملاحظة','نسبة الإنجاز %']
    :['الترتيب','الطالب','الأيام المفعّلة','في المسجد','في البيت','فائتة','الأذكار المنجزة','بر الوالدين المنجز','نسبة الإنجاز %'];
  const body=st.rows.map(r=>{if(!daily)return[r.rank,r.name,st.days,r.mosque,r.home,r.missed,r.athkar,r.birr,r.pct];const c=r.rec||{prayers:{},athkar:{}};
    return[r.rank,r.name,...st.act.map(p=>T[c.prayers[p.id]]||''),yn(c.athkar.morning),yn(c.athkar.evening),c.birr==='done'?'تم':c.birr==='reminder'?'يحتاج تذكير':'',c.note||'',r.pct]});
  const per={daily:'يومي',weekly:'أسبوعي',monthly:'شهري'}[st.period];
  return'\uFEFF'+[[`التقرير ${per}: ${st.dates[0]||''} - ${st.dates.at(-1)||''}`],head,...body].map(r=>r.map(csvCell).join(',')).join('\r\n');
}

// ---------- النسخ الاحتياطي ----------
function backup(){
  const recs=all('SELECT * FROM records ORDER BY student_id,day').map(r=>({studentId:r.student_id,day:r.day,...toApi(r)}));
  return{app:'tabe3-altaat',version:2,exportedAt:new Date().toISOString(),settings:{...settings(),disabledDays:disabledDays()},students:all('SELECT id,name FROM students ORDER BY id'),records:recs};
}
function parseBackup(b){
  if(!b||b.app!=='tabe3-altaat'||!b.settings||!Array.isArray(b.students)||!Array.isArray(b.records))fail(400,'ملف النسخة الاحتياطية غير صالح');
  const s=b.settings;if(!validDay(s.startDate)||!validDay(s.endDate)||s.startDate>s.endDate)fail(400,'فترة المتابعة في الملف غير صحيحة');
  const dis=(Array.isArray(s.disabledDays)?s.disabledDays:[]);if(!dis.every(validDay))fail(400,'أيام معطّلة غير صحيحة');
  const ids=new Set(),students=b.students.map(x=>{const id=int(x&&x.id);if(!id||ids.has(id)||typeof x.name!=='string'||!x.name.trim())fail(400,'بيانات الطلاب غير صحيحة');ids.add(id);return{id,name:x.name.trim().slice(0,60)}});
  const seen=new Set(),records=b.records.map(x=>{if(!x||!ids.has(int(x.studentId))||!validDay(x.day))fail(400,'سجل غير صحيح في الملف');const k=x.studentId+'|'+x.day;if(seen.has(k))fail(400,'سجلات مكررة');seen.add(k);return{sid:int(x.studentId),day:x.day,r:cleanRecord(x)}});
  return{settings:{startDate:s.startDate,endDate:s.endDate,fajrEnabled:s.fajrEnabled!==false,disabledDays:dis},students,records};
}

// ---------- المسارات ----------
const ROUTES=[];const route=(m,p,fn)=>ROUTES.push([m,new RegExp('^'+p+'$'),fn]);
route('POST','/api/login',(c)=>{
  throttle(c.ip);const{username,password}=c.body||{};
  if(typeof username!=='string'||typeof password!=='string')fail(400,'أدخل اسم المستخدم وكلمة المرور');
  const u=one('SELECT * FROM users WHERE username=? AND active=1',username.trim());
  const ok=checkPw(password,u?u.password_hash:DUMMY);if(!u||!ok)fail(401,'اسم المستخدم أو كلمة المرور غير صحيحة');
  attempts.delete(c.ip);run('DELETE FROM sessions WHERE expires_at<?',Date.now());
  const t=crypto.randomBytes(32).toString('hex');run('INSERT INTO sessions VALUES(?,?,?)',sha(t),u.id,Date.now()+7*864e5);
  c.cookie=`sid=${t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800${process.env.COOKIE_SECURE==='1'?'; Secure':''}`;
  return{user:pubUser(u)};
});
route('POST','/api/logout',c=>{const m=/sid=([a-f0-9]{64})/.exec(c.req.headers.cookie||'');if(m)run('DELETE FROM sessions WHERE token_hash=?',sha(m[1]));c.cookie='sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0';return{ok:true}});
route('GET','/api/me',c=>({user:pubUser(needUser(c.u))}));
route('GET','/api/state',c=>{needUser(c.u);return{user:pubUser(c.u),settings:settings(),disabledDays:disabledDays(),enabledDates:enabledDates(),students:visibleStudents(c.u)}});
route('PUT','/api/settings',c=>{needSup(c.u);const b=c.body||{},s=settings();
  const a=b.startDate??s.startDate,e=b.endDate??s.endDate,f=b.fajrEnabled??s.fajrEnabled;
  if(!validDay(a)||!validDay(e)||a>e)fail(400,'تاريخ البداية يجب أن يسبق النهاية');
  if(range(a,e).length>=366&&range(a,e).at(-1)<e)fail(400,'الفترة أطول من 366 يوماً');
  if(typeof f!=='boolean')fail(400,'قيمة الفجر غير صحيحة');
  run('UPDATE settings SET start_date=?,end_date=?,fajr_enabled=? WHERE id=1',a,e,+f);return{settings:settings()}});
route('PUT','/api/days',c=>{needSup(c.u);const d=c.body&&c.body.disabled;if(!Array.isArray(d)||!d.every(validDay))fail(400,'قائمة أيام غير صحيحة');
  tx(()=>{run('DELETE FROM disabled_days');for(const x of new Set(d))run('INSERT INTO disabled_days VALUES(?)',x)});return{disabledDays:disabledDays()}});
route('POST','/api/students',c=>{needSup(c.u);const n=typeof(c.body||{}).name==='string'?c.body.name.trim().slice(0,60):'';if(!n)fail(400,'اسم الطالب مطلوب');
  return{id:Number(run('INSERT INTO students(name,created_at) VALUES(?,?)',n,Date.now()).lastInsertRowid),name:n}});
route('DELETE','/api/students/(\\d+)',c=>{needSup(c.u);if(!run('DELETE FROM students WHERE id=?',+c.m[1]).changes)fail(404,'الطالب غير موجود');return{ok:true}});

route('GET','/api/records',c=>{needUser(c.u);const sid=studentFor(c.u,c.qs.get('student_id')),day=c.qs.get('day');if(!validDay(day))fail(400,'تاريخ غير صالح');
  return{record:toApi(one('SELECT * FROM records WHERE student_id=? AND day=?',sid,day))||null}});
route('PUT','/api/records',c=>{needUser(c.u);const b=c.body||{},sid=studentFor(c.u,b.student_id);
  if(!validDay(b.day)||!enabledDates().includes(b.day))fail(400,'هذا اليوم غير مفعّل للمتابعة');
  upsert(sid,b.day,cleanRecord(b.record),c.u.id);return{record:toApi(one('SELECT * FROM records WHERE student_id=? AND day=?',sid,b.day))}});
route('DELETE','/api/records',c=>{needUser(c.u);const sid=studentFor(c.u,c.qs.get('student_id')),day=c.qs.get('day');if(!validDay(day))fail(400,'تاريخ غير صالح');
  run('DELETE FROM records WHERE student_id=? AND day=?',sid,day);return{ok:true}});
route('GET','/api/stats',c=>computeStats(needUser(c.u),c.qs));
route('GET','/api/export/csv',c=>{const st=computeStats(needUser(c.u),c.qs);return{file:`tabe3-${st.period}-${st.ref}.csv`,mime:'text/csv; charset=utf-8',text:statsCsv(st)}});
route('GET','/api/export/backup',c=>{needSup(c.u);return{file:`tabe3-backup-${today()}.json`,mime:'application/json',text:JSON.stringify(backup(),null,2)}});
route('POST','/api/import',c=>{needSup(c.u);const d=parseBackup(c.body);
  if(c.qs.get('dry'))return{students:d.students.length,records:d.records.length};
  tx(()=>{run('DELETE FROM records');run('DELETE FROM students');run('DELETE FROM disabled_days');
    run('UPDATE settings SET start_date=?,end_date=?,fajr_enabled=? WHERE id=1',d.settings.startDate,d.settings.endDate,+d.settings.fajrEnabled);
    for(const x of d.settings.disabledDays)run('INSERT OR IGNORE INTO disabled_days VALUES(?)',x);
    for(const s of d.students)run('INSERT INTO students(id,name,created_at) VALUES(?,?,?)',s.id,s.name,Date.now());
    for(const r of d.records)upsert(r.sid,r.day,r.r,c.u.id)});return{ok:true}});

// ---------- إدارة الحسابات (للمشرف فقط) ----------
const userRow=u=>({...pubUser(u),active:!!u.active,studentIds:all('SELECT student_id id FROM parent_students WHERE parent_id=?',u.id).map(r=>r.id)});
function cleanUser(b,creating){
  if(!b||typeof b!=='object')fail(400,'بيانات غير صالحة');
  const displayName=typeof b.displayName==='string'?b.displayName.trim().slice(0,60):'';if(!displayName)fail(400,'الاسم المعروض مطلوب');
  if(!['parent','supervisor'].includes(b.role))fail(400,'الدور غير صحيح');
  if(creating&&!(typeof b.username==='string'&&/^[A-Za-z0-9_.-]{3,32}$/.test(b.username)))fail(400,'اسم المستخدم: 3-32 حرفاً إنجليزياً أو أرقاماً أو . _ -');
  if((creating||b.password)&&!(typeof b.password==='string'&&b.password.length>=8&&b.password.length<=128))fail(400,'كلمة المرور يجب ألا تقل عن 8 خانات');
  const ids=[...new Set((Array.isArray(b.studentIds)?b.studentIds:[]).map(int))];
  if(ids.some(i=>!i||!one('SELECT 1 FROM students WHERE id=?',i)))fail(400,'قائمة الطلاب تحتوي معرّفاً غير صحيح');
  return{displayName,role:b.role,ids,active:b.active!==false};
}
const link=(uid,ids)=>{run('DELETE FROM parent_students WHERE parent_id=?',uid);for(const i of ids)run('INSERT INTO parent_students VALUES(?,?)',uid,i)};
route('GET','/api/users',c=>{needSup(c.u);return{users:all('SELECT * FROM users ORDER BY id').map(userRow)}});
route('POST','/api/users',c=>{needSup(c.u);const v=cleanUser(c.body,true);
  if(one('SELECT 1 FROM users WHERE username=?',c.body.username))fail(409,'اسم المستخدم مستخدم مسبقاً');
  return tx(()=>{const id=Number(run('INSERT INTO users(username,password_hash,role,display_name,active,created_at) VALUES(?,?,?,?,?,?)',c.body.username,hashPw(c.body.password),v.role,v.displayName,+v.active,Date.now()).lastInsertRowid);
    if(v.role==='parent')link(id,v.ids);return{user:userRow(one('SELECT * FROM users WHERE id=?',id))}})});
route('PUT','/api/users/(\\d+)',c=>{needSup(c.u);const id=+c.m[1];if(!one('SELECT 1 FROM users WHERE id=?',id))fail(404,'الحساب غير موجود');
  const v=cleanUser(c.body,false);if(id===c.u.id&&(v.role!=='supervisor'||!v.active))fail(400,'لا يمكنك تعطيل حسابك أو تغيير دورك');
  tx(()=>{run('UPDATE users SET display_name=?,role=?,active=? WHERE id=?',v.displayName,v.role,+v.active,id);
    link(id,v.role==='parent'?v.ids:[]);
    if(c.body.password){run('UPDATE users SET password_hash=? WHERE id=?',hashPw(c.body.password),id);run('DELETE FROM sessions WHERE user_id=?',id)}
    if(!v.active)run('DELETE FROM sessions WHERE user_id=?',id)});return{user:userRow(one('SELECT * FROM users WHERE id=?',id))}});
route('DELETE','/api/users/(\\d+)',c=>{needSup(c.u);const id=+c.m[1];if(id===c.u.id)fail(400,'لا يمكنك حذف حسابك');
  if(!run('DELETE FROM users WHERE id=?',id).changes)fail(404,'الحساب غير موجود');return{ok:true}});

// ---------- الخادم ----------
const INDEX=path.join(__dirname,'public','index.html');
const SEC={'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer'};
function readBody(req){return new Promise((ok,no)=>{let n=0;const ch=[];req.on('data',d=>{n+=d.length;if(n>6e6){no(new HttpError(413,'الطلب كبير جداً'));req.destroy()}else ch.push(d)});
  req.on('end',()=>{if(!n)return ok(null);try{ok(JSON.parse(Buffer.concat(ch).toString('utf8')))}catch{no(new HttpError(400,'JSON غير صالح'))}});req.on('error',no)})}
http.createServer(async(req,res)=>{
  const url=new URL(req.url,'http://x'),send=(s,h,b)=>{res.writeHead(s,{...SEC,...h});res.end(b)};
  try{
    if(req.method==='GET'&&(url.pathname==='/'||url.pathname==='/index.html'))return send(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-cache'},fs.readFileSync(INDEX));
    if(!url.pathname.startsWith('/api/'))fail(404,'غير موجود');
    if(req.method!=='GET'&&req.headers.origin){let h;try{h=new URL(req.headers.origin).host}catch{}if(h!==req.headers.host)fail(403,'طلب مرفوض (مصدر غير مطابق)')}
    for(const[m,re,fn]of ROUTES){const mm=re.exec(url.pathname);if(m!==req.method||!mm)continue;
      const c={req,m:mm,qs:url.searchParams,u:auth(req),ip:req.socket.remoteAddress,body:req.method==='GET'||req.method==='DELETE'?null:await readBody(req)};
      const out=fn(c),h={'Cache-Control':'no-store'};if(c.cookie)h['Set-Cookie']=c.cookie;
      if(out&&out.text!==undefined)return send(200,{...h,'Content-Type':out.mime,'Content-Disposition':`attachment; filename="${out.file}"`},out.text);
      return send(200,{...h,'Content-Type':'application/json; charset=utf-8'},JSON.stringify(out));
    }
    fail(404,'المسار غير موجود');
  }catch(e){
    if(!(e instanceof HttpError))console.error(e);
    send(e.status||500,{'Content-Type':'application/json; charset=utf-8'},JSON.stringify({error:e.status?e.message:'خطأ داخلي في الخادم'}));
  }
}).listen(PORT,()=>console.log(`http://localhost:${PORT}`));
