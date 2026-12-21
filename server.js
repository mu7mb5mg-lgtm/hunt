// Сервер «Лес: Охота»: раздаёт игру (index.html) и передаёт сообщения между игроками по WebSocket.
// Без внешних зависимостей. Запуск: node server.js
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto'),zlib=require('zlib');
const PORT=process.env.PORT||3000,GUID='258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const HTML=path.join(__dirname,'index.html');
let gz=null;

// ===== Аккаунты: база Upstash Redis (если заданы ключи), иначе временный файл =====
const UP_URL=process.env.UPSTASH_REDIS_REST_URL,UP_TOK=process.env.UPSTASH_REDIS_REST_TOKEN,FILE=path.join(__dirname,'accounts.json');
let mem={},wt=null;try{mem=JSON.parse(fs.readFileSync(FILE,'utf8'))}catch(e){}
async function cmd(a){const r=await fetch(UP_URL,{method:'POST',headers:{Authorization:'Bearer '+UP_TOK},body:JSON.stringify(a)}),j=await r.json();if(j.error)throw new Error(j.error);return j.result}
const db={
 async get(k){if(UP_URL){const v=await cmd(['GET',k]);return v==null?null:JSON.parse(v)}return k in mem?JSON.parse(mem[k]):null},
 async set(k,v,nx){const s=JSON.stringify(v);if(UP_URL)return (await cmd(nx?['SET',k,s,'NX']:['SET',k,s]))==='OK';if(nx&&k in mem)return false;mem[k]=s;clearTimeout(wt);wt=setTimeout(()=>fs.writeFile(FILE,JSON.stringify(mem),()=>{}),300);return true},
 async del(k){if(UP_URL){await cmd(['DEL',k]);return}delete mem[k]}
};
console.log(UP_URL?'Аккаунты: Upstash Redis':'ВНИМАНИЕ: база не подключена, аккаунты хранятся во временном файле и пропадут при обновлении сервера');
let SECRET=process.env.AUTH_SECRET||'';
const ready=(async()=>{if(!SECRET){SECRET=await db.get('cfg:secret');if(!SECRET){await db.set('cfg:secret',crypto.randomBytes(32).toString('hex'),true);SECRET=await db.get('cfg:secret')}}})().catch(e=>console.error('db init:',e.message));
const sign=p=>crypto.createHmac('sha256',SECRET).update(p).digest('base64url');
const mkTok=k=>{const p=Buffer.from(JSON.stringify({k,t:Date.now()})).toString('base64url');return p+'.'+sign(p)};
function tokKey(t){if(typeof t!=='string')return null;const [p,s]=t.split('.');if(!p||!s)return null;const e=sign(p);if(e.length!==s.length||!crypto.timingSafeEqual(Buffer.from(e),Buffer.from(s)))return null;try{const o=JSON.parse(Buffer.from(p,'base64url'));return Date.now()-o.t<90*864e5?o.k:null}catch(x){return null}}
const hp=(pw,salt)=>new Promise((ok,no)=>crypto.scrypt(pw,salt,32,(e,b)=>e?no(e):ok(b.toString('hex'))));
const NICK=/^[A-Za-zА-Яа-яЁё0-9_-]{3,14}$/,EMRE=/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/,KEYS=['g','fhn','fhid','fhAv','fhAvImg','fhDaily','fhCodes','fhEco500'];
const clean=d=>{const o={};if(d&&typeof d==='object')KEYS.forEach(k=>{if(typeof d[k]==='string'&&d[k].length<400000)o[k]=d[k]});return o};
const out=(res,c,o)=>{res.writeHead(c,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(o))};
const hits=new Map();setInterval(()=>hits.clear(),60000);
async function api(req,res){
 if(req.method!=='POST')return out(res,405,{err:'method'});
 let raw='';for await(const c of req){raw+=c;if(raw.length>1.2e6)return out(res,413,{err:'Слишком большой запрос'})}
 let b;try{b=JSON.parse(raw)}catch(e){return out(res,400,{err:'bad json'})}
 await ready;if(!SECRET)return out(res,503,{err:'База данных недоступна, попробуйте позже'});
 const p=req.url.slice(5).split('?')[0],ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress).split(',')[0].trim();
 try{
  if(p==='register'||p==='login'){const n=(hits.get(ip)||0)+1;hits.set(ip,n);if(n>20)return out(res,200,{err:'Слишком много попыток, подождите минуту'})}
  if(p==='register'){
   const nick=String(b.nick||'').trim(),pw=String(b.pw||''),em=String(b.email||'').trim().toLowerCase();
   if(!NICK.test(nick))return out(res,200,{err:'Ник: 3–14 символов, буквы, цифры, _ и -'});
   if(em&&!EMRE.test(em))return out(res,200,{err:'Проверьте адрес почты'});
   if(pw.length<4||pw.length>100)return out(res,200,{err:'Пароль: от 4 символов'});
   const key=nick.toLowerCase(),salt=crypto.randomBytes(8).toString('hex'),u={n:nick,s:salt,h:await hp(pw,salt),e:em,d:clean(b.data),rev:1};
   if(!await db.set('u:'+key,u,true))return out(res,200,{err:'Такой ник уже занят'});
   if(em&&!await db.set('e:'+em,key,true)){await db.del('u:'+key);return out(res,200,{err:'Эта почта уже используется'})}
   return out(res,200,{token:mkTok(key),nick,email:em,data:u.d,rev:1});
  }
  if(p==='login'){
   const id=String(b.id||'').trim().toLowerCase().slice(0,80),pw=String(b.pw||'').slice(0,100);
   const key=id.includes('@')?await db.get('e:'+id):id,u=key&&await db.get('u:'+key);
   if(!u)return out(res,200,{nf:1});
   const h=await hp(pw,u.s);if(h.length!==u.h.length||!crypto.timingSafeEqual(Buffer.from(h),Buffer.from(u.h)))return out(res,200,{err:'Неверный ник/почта или пароль'});
   return out(res,200,{token:mkTok(key),nick:u.n,email:u.e,data:u.d,rev:u.rev});
  }
  const key=tokKey(b.token),u=key&&await db.get('u:'+key);
  if(!u)return out(res,200,{auth:1,err:'Сессия истекла. Выйдите из аккаунта и войдите снова.'});
  if(p==='me')return out(res,200,{nick:u.n,email:u.e,data:u.d,rev:u.rev});
  if(p==='save'){if(b.rev!==u.rev)return out(res,200,{conflict:1,rev:u.rev});u.d=clean(b.data);u.rev++;await db.set('u:'+key,u);return out(res,200,{rev:u.rev})}
  if(p==='email'){
   const em=String(b.email||'').trim().toLowerCase();if(!EMRE.test(em))return out(res,200,{err:'Проверьте адрес почты'});
   if(!await db.set('e:'+em,key,true)&&await db.get('e:'+em)!==key)return out(res,200,{err:'Эта почта уже используется'});
   if(u.e&&u.e!==em)await db.del('e:'+u.e);u.e=em;await db.set('u:'+key,u);return out(res,200,{ok:1});
  }
  out(res,404,{err:'unknown'});
 }catch(e){console.error(p,e.message);out(res,500,{err:'Ошибка сервера, попробуйте позже'})}
}
const server=http.createServer((req,res)=>{
  if(req.url==='/health'){res.end('ok');return}
  if(req.url.startsWith('/api/')){api(req,res);return}
  fs.readFile(HTML,(e,b)=>{
    if(e){res.writeHead(404);res.end('index.html не найден рядом с server.js');return}
    const h={'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-cache'};
    if(/gzip/.test(req.headers['accept-encoding']||'')){gz=gz&&gz.src===b.length?gz:{src:b.length,d:zlib.gzipSync(b)};h['Content-Encoding']='gzip';res.writeHead(200,h);res.end(gz.d)}
    else{res.writeHead(200,h);res.end(b)}
  });
});
const rooms=new Map(),dirty=new Set();
const RN=/^[a-z0-9_.-]{1,48}$/;
function frame(op,p){const n=p.length;let h;if(n<126)h=Buffer.from([128|op,n]);else if(n<65536){h=Buffer.alloc(4);h[0]=128|op;h[1]=126;h.writeUInt16BE(n,2)}else{h=Buffer.alloc(10);h[0]=128|op;h[1]=127;h.writeBigUInt64BE(BigInt(n),2)}return Buffer.concat([h,p])}
function send(c,o){if(!c.dead)try{c.sock.write(frame(1,Buffer.from(JSON.stringify(o))))}catch(e){}}
function leave(c,name){const r=rooms.get(name);if(!r)return;r.delete(c.id);c.rooms.delete(name);delete c.pres[name];if(!r.size)rooms.delete(name);else dirty.add(name)}
function kill(c){if(c.dead)return;c.dead=true;try{c.sock.destroy()}catch(e){}[...c.rooms].forEach(n=>leave(c,n))}
function handle(c,txt){
  let m;try{m=JSON.parse(txt)}catch(e){return}
  if(!m||typeof m.room!=='string'||!RN.test(m.room))return;
  const n=m.room;
  if(m.t==='join'){
    if(c.rooms.size>=4&&!c.rooms.has(n))return;
    let r=rooms.get(n);if(!r){r=new Map();rooms.set(n,r)}
    if(r.size>=(n==='lobby'?300:12)&&!r.has(c.id))return;
    r.set(c.id,c);c.rooms.add(n);c.pres[n]=c.pres[n]||{};dirty.add(n);
  }else if(m.t==='leave')leave(c,n);
  else if(!c.rooms.has(n))return;
  else if(m.t==='pres'){if(m.p&&typeof m.p==='object'&&JSON.stringify(m.p).length<2048){c.pres[n]=m.p;dirty.add(n)}}
  else if(m.t==='emit'){
    if(typeof m.topic!=='string'||!/^[a-z][a-z0-9_.-]{0,47}$/.test(m.topic)||JSON.stringify(m.data||0).length>4096)return;
    const o={t:'msg',room:n,topic:m.topic,data:m.data,peer:c.id};
    rooms.get(n).forEach(x=>send(x,o));
  }
}
function parse(c){
  while(c.buf.length>=2){
    const b0=c.buf[0],b1=c.buf[1],op=b0&15,fin=b0&128;let len=b1&127,off=2;
    if(!(b1&128))return kill(c);
    if(len===126){if(c.buf.length<4)return;len=c.buf.readUInt16BE(2);off=4}
    else if(len===127){if(c.buf.length<10)return;len=Number(c.buf.readBigUInt64BE(2));off=10}
    if(len>16384)return kill(c);
    if(c.buf.length<off+4+len)return;
    const mk=c.buf.subarray(off,off+4),d=Buffer.from(c.buf.subarray(off+4,off+4+len));
    for(let i=0;i<d.length;i++)d[i]^=mk[i&3];
    c.buf=c.buf.subarray(off+4+len);
    if(op===8){try{c.sock.write(frame(8,Buffer.alloc(0)))}catch(e){}return kill(c)}
    if(op===9){try{c.sock.write(frame(10,d))}catch(e){}continue}
    if(op===10){c.alive=true;continue}
    if(op===1||op===0){c.msg=(op===1?'':c.msg||'')+d.toString('utf8');if(c.msg.length>20000)return kill(c);if(fin){const t=c.msg;c.msg='';if(++c.rate>120)continue;handle(c,t)}}
  }
}
server.on('upgrade',(req,sock)=>{
  const k=req.headers['sec-websocket-key'];
  if(!k){sock.destroy();return}
  sock.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+crypto.createHash('sha1').update(k+GUID).digest('base64')+'\r\n\r\n');
  sock.setNoDelay(true);
  const c={sock,id:crypto.randomBytes(5).toString('hex'),rooms:new Set(),pres:{},buf:Buffer.alloc(0),alive:true,rate:0,dead:false,msg:''};
  sock.on('data',b=>{c.buf=Buffer.concat([c.buf,b]);parse(c)});
  sock.on('close',()=>kill(c));sock.on('error',()=>kill(c));
  send(c,{t:'hello',id:c.id});
});
setInterval(()=>{ // рассылка списков игроков (не чаще раза в 60 мс)
  dirty.forEach(n=>{const r=rooms.get(n);if(!r)return;const list=[...r.values()].map(x=>[x.id,x.pres[n]||{}]),o={t:'peers',room:n,peers:list};r.forEach(x=>send(x,o))});
  dirty.clear();
},60);
setInterval(()=>{ // пинг и сброс счётчика частоты
  rooms.forEach(r=>r.forEach(c=>{c.rate=0}));
  clients().forEach(c=>{if(!c.alive)return kill(c);c.alive=false;try{c.sock.write(frame(9,Buffer.alloc(0)))}catch(e){}});
},25000);
setInterval(()=>{clients().forEach(c=>{c.rate=0})},1000);
function clients(){const s=new Set();rooms.forEach(r=>r.forEach(c=>s.add(c)));return s}
server.listen(PORT,()=>console.log('Лес: Охота — сервер на порту '+PORT));
