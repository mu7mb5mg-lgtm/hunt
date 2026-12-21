// Сервер «Лес: Охота»: раздаёт игру (index.html) и передаёт сообщения между игроками по WebSocket.
// Без внешних зависимостей. Запуск: node server.js
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto'),zlib=require('zlib');
const PORT=process.env.PORT||3000,GUID='258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const HTML=path.join(__dirname,'index.html');
let gz=null;
const server=http.createServer((req,res)=>{
  if(req.url==='/health'){res.end('ok');return}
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
