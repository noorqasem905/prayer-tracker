'use strict';
// متابع الطاعات: دالة Vercel Serverless واحدة تخدم كل مسارات /api/* فوق Supabase PostgreSQL
const crypto=require('node:crypto');
const {Pool,types}=require('pg');
const bcrypt=require('bcryptjs');
types.setTypeParser(1082,v=>v); // DATE تبقى نصاً YYYY-MM-DD بلا تحويل منطقة زمنية
types.setTypeParser(20, v => Number(v)); // BIGINT يتحول إلى رقم بدل نص

const pool=global.__tabe3Pool||(global.__tabe3Pool=new Pool({
  connectionString:process.env.DATABASE_URL,max:1,idleTimeoutMillis:10000,connectionTimeoutMillis:8000,
  ssl:process.env.PGSSL==='disable'?false:{rejectUnauthorized:false}
}));

// ---------- أدوات ----------
const q=async(sql,p=[],c=pool)=>(await c.query(sql,p)).rows;
const one=async(sql,p=[],c=pool)=>(await q(sql,p,c))[0];
const run=async(sql,p=[],c=pool)=>(await c.query(sql,p)).rowCount;
async function tx(fn){const c=await pool.connect();try{await c.query('BEGIN');const r=await fn(c);await c.query('COMMIT');return r}catch(e){try{await c.query('ROLLBACK')}catch{}throw e}finally{c.release()}}
class HttpError extends Error{constructor(s,m){super(m);this.status=s}}
const fail=(s,m)=>{throw new HttpError(s,m)};
const sha=s=>crypto.createHash('sha256').update(s).digest('hex');
const scrypt=(pw,salt)=>new Promise((ok,no)=>crypto.scrypt(pw,salt,64,(e,k)=>e?no(e):ok(k)));
const hashPw=async pw=>{const s=crypto.randomBytes(16);return`scrypt$${s.toString('hex')}$${(await scrypt(pw,s)).toString('hex')}`};
// يدعم: scrypt$salt$key (صيغة التطبيق) و bcrypt ($2a$/$2b$/$2y$ من pgcrypto). أي تجزئة تالفة = رفض بدل خطأ 500.
async function checkPw(pw,h){
  try{
    if(typeof pw!=='string'||typeof h!=='string'||!h)return false;
    if(/^\$2[aby]\$\d{2}\$/.test(h))return await bcrypt.compare(pw,h.replace(/^\$2y\$/,'$2a$'));
    if(h.startsWith('scrypt$')){
      const[,s,k]=h.split('$'),salt=Buffer.from(s||'','hex'),want=Buffer.from(k||'','hex');
      if(!salt.length||want.length!==64)return false;
      const got=await scrypt(pw,salt);
      return got.length===want.length&&crypto.timingSafeEqual(got,want);
    }
    return false;
  }catch(e){console.error('checkPw failed:',e.code||e.message);return false}
}
let DUMMY;const dummy=async()=>DUMMY||(DUMMY=await hashPw('dummy-password'));
const ISO=/^\d{4}-\d{2}-\d{2}$/,P=['fajr','dhuhr','asr','maghrib','isha'];
const PRAYERS=[['fajr','الفجر'],['dhuhr','الظهر'],['asr','العصر'],['maghrib','المغرب'],['isha','العشاء']].map(([id,name])=>({id,name}));
const validDay=d=>typeof d==='string'&&ISO.test(d)&&new Date(d+'T00:00:00Z').toISOString().slice(0,10)===d;
const addDays=(d,n)=>new Date(Date.parse(d+'T00:00:00Z')+n*864e5).toISOString().slice(0,10);
const today=()=>new Date().toLocaleDateString('en-CA',{timeZone:process.env.APP_TZ||'Asia/Amman'});
const range=(a,b)=>{const o=[];for(let d=a;d<=b&&o.length<366;d=addDays(d,1))o.push(d);return o};
const int=v=>{const n=Number(v);return Number.isInteger(n)&&n>0&&n<2147483647?n:null};

// ---------- الإعدادات والأيام ----------
const settings=async()=>{const r=await one('SELECT start_date s,end_date e,fajr_enabled f FROM settings WHERE id=1');return{startDate:r.s,endDate:r.e,fajrEnabled:r.f}};
const disabledDays=async()=>(await q('SELECT day FROM disabled_days ORDER BY day')).map(r=>r.day);
const enabledDates=async()=>{const s=await settings(),off=new Set(await disabledDays());return range(s.startDate,s.endDate).filter(d=>!off.has(d))};
const activePrayers=async()=>{const s=await settings();return PRAYERS.filter(p=>p.id!=='fajr'||s.fajrEnabled)};

// ---------- المصادقة والصلاحيات ----------
async function bootstrap(){
  if(await one('SELECT 1 FROM users LIMIT 1'))return;
  const u=process.env.ADMIN_USER||'admin',p=process.env.ADMIN_PASS;if(!p)return;
  await run("INSERT INTO users(username,password_hash,role,display_name) VALUES($1,$2,'supervisor','المشرف') ON CONFLICT DO NOTHING",[u,await hashPw(p)]);
}
async function auth(req){
  const m=/(?:^|;\s*)sid=([a-f0-9]{64})/.exec(req.headers.cookie||'');if(!m)return null;
  return (await one('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now() AND u.active',[sha(m[1])]))||null;
}
const needUser=u=>u||fail(401,'يجب تسجيل الدخول');
const needSup=u=>{needUser(u);if(u.role!=='supervisor')fail(403,'هذه العملية للمشرف فقط')};
const owns=async(u,sid)=>u.role==='supervisor'||!!(await one('SELECT 1 FROM parent_students WHERE parent_id=$1 AND student_id=$2',[u.id,sid]));
async function studentFor(u,v){
  const id=int(v);if(!id)fail(400,'معرّف الطالب غير صالح');
  if(!(await one('SELECT 1 FROM students WHERE id=$1',[id])))fail(404,'الطالب غير موجود');
  if(!(await owns(u,id)))fail(403,'ليس لديك صلاحية على هذا الطالب');return id;
}
const visibleStudents=u=>u.role==='supervisor'?q('SELECT id,name FROM students ORDER BY id'):q('SELECT s.id,s.name FROM students s JOIN parent_students ps ON ps.student_id=s.id WHERE ps.parent_id=$1 ORDER BY s.id',[u.id]);
const pubUser=u=>({id:u.id,username:u.username,displayName:u.display_name,role:u.role});
async function throttle(ip){
  const r=await one(`INSERT INTO login_attempts(ip,count,reset_at) VALUES($1,1,now()+interval '15 minutes')
    ON CONFLICT(ip) DO UPDATE SET count=CASE WHEN login_attempts.reset_at<now() THEN 1 ELSE login_attempts.count+1 END,
    reset_at=CASE WHEN login_attempts.reset_at<now() THEN now()+interval '15 minutes' ELSE login_attempts.reset_at END RETURNING count`,[ip]);
  if(r.count>10)fail(429,'محاولات كثيرة. حاول بعد 15 دقيقة.');
}
const cookieFlags=()=>`HttpOnly; SameSite=Lax; Path=/${process.env.VERCEL||process.env.NODE_ENV==='production'?'; Secure':''}`;

// ---------- السجلات ----------
const toApi=r=>r&&{prayers:Object.fromEntries(P.map(p=>[p,r[p]])),athkar:{morning:r.athkar_morning,evening:r.athkar_evening},birr:r.birr,note:r.note,updatedAt:new Date(r.updated_at).toISOString()};
function cleanRecord(b){
  if(!b||typeof b!=='object')fail(400,'سجل غير صالح');
  const pr=b.prayers||{},at=b.athkar||{},o={};
  for(const p of P){const v=pr[p]??null;if(v!==null&&!['mosque','home','missed'].includes(v))fail(400,'قيمة صلاة غير صحيحة');o[p]=v}
  for(const k of['morning','evening']){const v=at[k]??null;if(v!==null&&typeof v!=='boolean')fail(400,'قيمة ذكر غير صحيحة');o['athkar_'+k]=v}
  const bi=b.birr??null;if(bi!==null&&!['done','reminder'].includes(bi))fail(400,'قيمة بر الوالدين غير صحيحة');
  o.birr=bi;o.note=typeof b.note==='string'?b.note.trim().slice(0,500):'';return o;
}
const upsert=(sid,day,r,uid,c=pool)=>run(`INSERT INTO records(student_id,day,fajr,dhuhr,asr,maghrib,isha,athkar_morning,athkar_evening,birr,note,updated_by,updated_at)
  VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now()) ON CONFLICT(student_id,day) DO UPDATE SET fajr=EXCLUDED.fajr,dhuhr=EXCLUDED.dhuhr,asr=EXCLUDED.asr,
  maghrib=EXCLUDED.maghrib,isha=EXCLUDED.isha,athkar_morning=EXCLUDED.athkar_morning,athkar_evening=EXCLUDED.athkar_evening,
  birr=EXCLUDED.birr,note=EXCLUDED.note,updated_by=EXCLUDED.updated_by,updated_at=now()`,
  [sid,day,r.fajr,r.dhuhr,r.asr,r.maghrib,r.isha,r.athkar_morning,r.athkar_evening,r.birr,r.note,uid],c);
const getRec=(sid,day)=>one('SELECT * FROM records WHERE student_id=$1 AND day=$2',[sid,day]);

// ---------- الإحصائيات (كلها في الخادم) ----------
async function computeStats(u,qs){
  const period=['daily','weekly','monthly'].includes(qs.get('period'))?qs.get('period'):'daily';
  const [days,act,students]=await Promise.all([enabledDates(),activePrayers(),visibleStudents(u)]);
  const per=act.length+3;let ref=qs.get('ref')||'';
  if(!days.includes(ref))ref=days.includes(today())?today():(days[0]||'');
  const dates=!ref?[]:period==='daily'?[ref]:period==='weekly'?days.filter(d=>d>addDays(ref,-7)&&d<=ref):days.filter(d=>d.slice(0,7)===ref.slice(0,7));
  const byKey=new Map();
  if(dates.length)for(const r of await q('SELECT * FROM records WHERE day=ANY($1::date[])',[dates]))byKey.set(r.student_id+'|'+r.day,r);
  const done=r=>!r?0:act.filter(p=>r[p.id]==='mosque'||r[p.id]==='home').length+(r.athkar_morning===true)+(r.athkar_evening===true)+(r.birr==='done');
  let rows=students.map(s=>{
    const a={id:s.id,name:s.name,mosque:0,home:0,missed:0,athkar:0,birr:0};let d=0;
    for(const day of dates){const r=byKey.get(s.id+'|'+day);if(!r)continue;
      for(const p of act){if(r[p.id]==='mosque')a.mosque++;else if(r[p.id]==='home')a.home++;else if(r[p.id]==='missed')a.missed++}
      a.athkar+=(r.athkar_morning===true)+(r.athkar_evening===true);a.birr+=r.birr==='done';d+=done(r)}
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
async function backup(){
  const recs=(await q('SELECT * FROM records ORDER BY student_id,day')).map(r=>({studentId:r.student_id,day:r.day,...toApi(r)}));
  return{app:'tabe3-altaat',version:2,exportedAt:new Date().toISOString(),settings:{...await settings(),disabledDays:await disabledDays()},students:await q('SELECT id,name FROM students ORDER BY id'),records:recs};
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
route('POST','/api/login',async c=>{
  const ip=(c.req.headers['x-forwarded-for']||'').split(',')[0].trim()||c.req.socket.remoteAddress||'unknown';
  try{await throttle(ip)}catch(e){if(e instanceof HttpError)throw e;console.error('throttle failed (login continues):',e.message)}
  const{username,password}=c.body||{};
  if(typeof username!=='string'||typeof password!=='string')fail(400,'أدخل اسم المستخدم وكلمة المرور');
  await bootstrap();
  const u=await one('SELECT * FROM users WHERE lower(username)=lower($1) AND active',[username.trim()]);
  const ok=await checkPw(password,u?u.password_hash:await dummy());if(!u||!ok)fail(401,'اسم المستخدم أو كلمة المرور غير صحيحة');
  if(/^\$2[aby]\$/.test(u.password_hash))await run('UPDATE users SET password_hash=$1 WHERE id=$2',[await hashPw(password),u.id]).catch(()=>{}); // ترقية bcrypt إلى scrypt بصمت
  await run('DELETE FROM login_attempts WHERE ip=$1',[ip]).catch(()=>{});await run('DELETE FROM sessions WHERE expires_at<now()');
  const t=crypto.randomBytes(32).toString('hex');await run("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '7 days')",[sha(t),u.id]);
  c.cookie=`sid=${t}; ${cookieFlags()}; Max-Age=604800`;return{user:pubUser(u)};
});
route('POST','/api/logout',async c=>{const m=/sid=([a-f0-9]{64})/.exec(c.req.headers.cookie||'');if(m)await run('DELETE FROM sessions WHERE token_hash=$1',[sha(m[1])]);c.cookie=`sid=; ${cookieFlags()}; Max-Age=0`;return{ok:true}});
route('GET','/api/me',async c=>({user:pubUser(needUser(c.u))}));
route('GET','/api/state',async c=>{needUser(c.u);const[st,dd,ed,stu]=await Promise.all([settings(),disabledDays(),enabledDates(),visibleStudents(c.u)]);return{user:pubUser(c.u),settings:st,disabledDays:dd,enabledDates:ed,students:stu}});
route('PUT','/api/settings',async c=>{needSup(c.u);const b=c.body||{},s=await settings();
  const a=b.startDate??s.startDate,e=b.endDate??s.endDate,f=b.fajrEnabled??s.fajrEnabled;
  if(!validDay(a)||!validDay(e)||a>e)fail(400,'تاريخ البداية يجب أن يسبق النهاية');
  const r=range(a,e);if(r.length>=366&&r.at(-1)<e)fail(400,'الفترة أطول من 366 يوماً');
  if(typeof f!=='boolean')fail(400,'قيمة الفجر غير صحيحة');
  await run('UPDATE settings SET start_date=$1,end_date=$2,fajr_enabled=$3 WHERE id=1',[a,e,f]);return{settings:await settings()}});
route('PUT','/api/days',async c=>{needSup(c.u);const d=c.body&&c.body.disabled;if(!Array.isArray(d)||!d.every(validDay))fail(400,'قائمة أيام غير صحيحة');
  await tx(async cl=>{await run('DELETE FROM disabled_days',[],cl);await run('INSERT INTO disabled_days(day) SELECT unnest($1::date[]) ON CONFLICT DO NOTHING',[[...new Set(d)]],cl)});return{disabledDays:await disabledDays()}});
route('POST','/api/students',async c=>{needSup(c.u);const n=typeof(c.body||{}).name==='string'?c.body.name.trim().slice(0,60):'';if(!n)fail(400,'اسم الطالب مطلوب');
  return{id:(await one('INSERT INTO students(name) VALUES($1) RETURNING id',[n])).id,name:n}});
route('DELETE','/api/students/(\\d+)',async c=>{needSup(c.u);const id=int(c.m[1]);if(!id||!(await run('DELETE FROM students WHERE id=$1',[id])))fail(404,'الطالب غير موجود');return{ok:true}});

route('GET','/api/records',async c=>{needUser(c.u);const sid=await studentFor(c.u,c.qs.get('student_id')),day=c.qs.get('day');if(!validDay(day))fail(400,'تاريخ غير صالح');
  return{record:toApi(await getRec(sid,day))||null}});
route('PUT','/api/records',async c=>{needUser(c.u);const b=c.body||{},sid=await studentFor(c.u,b.student_id);
  if(!validDay(b.day)||!(await enabledDates()).includes(b.day))fail(400,'هذا اليوم غير مفعّل للمتابعة');
  await upsert(sid,b.day,cleanRecord(b.record),c.u.id);return{record:toApi(await getRec(sid,b.day))}});
route('DELETE','/api/records',async c=>{needUser(c.u);const sid=await studentFor(c.u,c.qs.get('student_id')),day=c.qs.get('day');if(!validDay(day))fail(400,'تاريخ غير صالح');
  await run('DELETE FROM records WHERE student_id=$1 AND day=$2',[sid,day]);return{ok:true}});
route('GET','/api/stats',async c=>computeStats(needUser(c.u),c.qs));
route('GET','/api/export/csv',async c=>{const st=await computeStats(needUser(c.u),c.qs);return{file:`tabe3-${st.period}-${st.ref}.csv`,mime:'text/csv; charset=utf-8',text:statsCsv(st)}});
route('GET','/api/export/backup',async c=>{needSup(c.u);return{file:`tabe3-backup-${today()}.json`,mime:'application/json',text:JSON.stringify(await backup(),null,2)}});
route('POST','/api/import',async c=>{needSup(c.u);const d=parseBackup(c.body);
  if(c.qs.get('dry'))return{students:d.students.length,records:d.records.length};
  await tx(async cl=>{await run('DELETE FROM records',[],cl);await run('DELETE FROM students',[],cl);await run('DELETE FROM disabled_days',[],cl);
    await run('UPDATE settings SET start_date=$1,end_date=$2,fajr_enabled=$3 WHERE id=1',[d.settings.startDate,d.settings.endDate,d.settings.fajrEnabled],cl);
    if(d.settings.disabledDays.length)await run('INSERT INTO disabled_days(day) SELECT unnest($1::date[]) ON CONFLICT DO NOTHING',[d.settings.disabledDays],cl);
    for(const s of d.students)await run('INSERT INTO students(id,name) VALUES($1,$2)',[s.id,s.name],cl);
    await run("SELECT setval(pg_get_serial_sequence('students','id'),GREATEST((SELECT max(id) FROM students),1))",[],cl);
    for(const r of d.records)await upsert(r.sid,r.day,r.r,c.u.id,cl)});return{ok:true}});

// ---------- إدارة الحسابات (للمشرف فقط) ----------
const userRow=async u=>({...pubUser(u),active:u.active,studentIds:(await q('SELECT student_id id FROM parent_students WHERE parent_id=$1 ORDER BY student_id',[u.id])).map(r=>r.id)});
async function cleanUser(b,creating){
  if(!b||typeof b!=='object')fail(400,'بيانات غير صالحة');
  const displayName=typeof b.displayName==='string'?b.displayName.trim().slice(0,60):'';if(!displayName)fail(400,'الاسم المعروض مطلوب');
  if(!['parent','supervisor'].includes(b.role))fail(400,'الدور غير صحيح');
  if(creating&&!(typeof b.username==='string'&&/^[A-Za-z0-9_.-]{3,32}$/.test(b.username)))fail(400,'اسم المستخدم: 3-32 حرفاً إنجليزياً أو أرقاماً أو . _ -');
  if((creating||b.password)&&!(typeof b.password==='string'&&b.password.length>=8&&b.password.length<=128))fail(400,'كلمة المرور يجب ألا تقل عن 8 خانات');
  const ids=[...new Set((Array.isArray(b.studentIds)?b.studentIds:[]).map(int))];
  if(ids.some(i=>!i)||(ids.length&&(await q('SELECT id FROM students WHERE id=ANY($1::int[])',[ids])).length!==ids.length))fail(400,'قائمة الطلاب تحتوي معرّفاً غير صحيح');
  return{displayName,role:b.role,ids,active:b.active!==false};
}
const link=async(uid,ids,c)=>{await run('DELETE FROM parent_students WHERE parent_id=$1',[uid],c);if(ids.length)await run('INSERT INTO parent_students(parent_id,student_id) SELECT $1,unnest($2::int[])',[uid,ids],c)};
route('GET','/api/users',async c=>{needSup(c.u);const us=await q('SELECT * FROM users ORDER BY id');return{users:await Promise.all(us.map(userRow))}});
route('POST','/api/users',async c=>{needSup(c.u);const v=await cleanUser(c.body,true);
  if(await one('SELECT 1 FROM users WHERE lower(username)=lower($1)',[c.body.username]))fail(409,'اسم المستخدم مستخدم مسبقاً');
  const hash=await hashPw(c.body.password);
  const id=await tx(async cl=>{const r=await one('INSERT INTO users(username,password_hash,role,display_name,active) VALUES($1,$2,$3,$4,$5) RETURNING id',[c.body.username,hash,v.role,v.displayName,v.active],cl);
    if(v.role==='parent')await link(r.id,v.ids,cl);return r.id});
  return{user:await userRow(await one('SELECT * FROM users WHERE id=$1',[id]))}});
route('PUT','/api/users/(\\d+)',async c=>{needSup(c.u);const id=int(c.m[1]);if(!id||!(await one('SELECT 1 FROM users WHERE id=$1',[id])))fail(404,'الحساب غير موجود');
  const v=await cleanUser(c.body,false);if(id===c.u.id&&(v.role!=='supervisor'||!v.active))fail(400,'لا يمكنك تعطيل حسابك أو تغيير دورك');
  const hash=c.body.password?await hashPw(c.body.password):null;
  await tx(async cl=>{await run('UPDATE users SET display_name=$1,role=$2,active=$3 WHERE id=$4',[v.displayName,v.role,v.active,id],cl);
    await link(id,v.role==='parent'?v.ids:[],cl);
    if(hash){await run('UPDATE users SET password_hash=$1 WHERE id=$2',[hash,id],cl);await run('DELETE FROM sessions WHERE user_id=$1',[id],cl)}
    if(!v.active)await run('DELETE FROM sessions WHERE user_id=$1',[id],cl)});
  return{user:await userRow(await one('SELECT * FROM users WHERE id=$1',[id]))}});
route('DELETE','/api/users/(\\d+)',async c=>{needSup(c.u);const id=int(c.m[1]);if(id===c.u.id)fail(400,'لا يمكنك حذف حسابك');
  if(!id||!(await run('DELETE FROM users WHERE id=$1',[id])))fail(404,'الحساب غير موجود');return{ok:true}});

// ---------- المعالج ----------
async function readBody(req){
  if(req.method==='GET'||req.method==='DELETE')return null;
  let b;
  if('body' in req){try{b=req.body}catch{fail(400,'JSON غير صالح')}}
  else b=await new Promise((ok,no)=>{let n=0;const ch=[];req.on('data',d=>{n+=d.length;if(n>4e6){no(new HttpError(413,'الطلب كبير جداً'));req.destroy()}else ch.push(d)});req.on('end',()=>ok(Buffer.concat(ch).toString('utf8')));req.on('error',no)});
  if(Buffer.isBuffer(b))b=b.toString('utf8');
  if(typeof b==='string'){if(!b)return null;try{return JSON.parse(b)}catch{fail(400,'JSON غير صالح')}}
  return b||null;
}
module.exports=async(req,res)=>{
  const send=(s,h,b)=>{res.statusCode=s;for(const[k,v]of Object.entries(h))res.setHeader(k,v);res.end(b)};
  try{
    const url=new URL(req.url,'http://x');
    if(!url.pathname.startsWith('/api/'))fail(404,'غير موجود');
    if(req.method!=='GET'&&req.headers.origin){let h;try{h=new URL(req.headers.origin).host}catch{}if(h!==(req.headers['x-forwarded-host']||req.headers.host))fail(403,'طلب مرفوض (مصدر غير مطابق)')}
    for(const[m,re,fn]of ROUTES){const mm=re.exec(url.pathname);if(m!==req.method||!mm)continue;
      const c={req,m:mm,qs:url.searchParams,u:await auth(req),body:await readBody(req)};
      const out=await fn(c),h={'Cache-Control':'no-store'};if(c.cookie)h['Set-Cookie']=c.cookie;
      if(out&&out.text!==undefined)return send(200,{...h,'Content-Type':out.mime,'Content-Disposition':`attachment; filename="${out.file}"`},out.text);
      return send(200,{...h,'Content-Type':'application/json; charset=utf-8'},JSON.stringify(out));
    }
    fail(404,'المسار غير موجود');
  }catch(e){
    if(!(e instanceof HttpError))console.error(e);
    const st=e.status||(e.code==='23505'?409:500);
    send(st,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'},JSON.stringify({error:e.status?e.message:e.code==='23505'?'القيمة موجودة مسبقاً':'خطأ داخلي في الخادم'}));
  }
};
