const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const HOST = '127.0.0.1';
const PORT = Number(process.env.PORT || 4177);
const DATA_DIR = path.join(process.env.LOCALAPPDATA || process.cwd(), 'MoyanToolsLocal');
const VAULT_FILE = path.join(DATA_DIR, 'vault.enc.json');
const sessions = new Map();
fs.mkdirSync(DATA_DIR, { recursive: true });

const html = fs.readFileSync(path.join(__dirname, 'ui.html'), 'utf8');

function json(res, status, value) {
  res.writeHead(status, {'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});
  res.end(JSON.stringify(value));
}
function readBody(req) {
  return new Promise((resolve,reject) => {
    let s='';
    req.on('data', c => { s+=c; if(s.length>35e6) reject(Error('请求过大（最大 35 MB）')); });
    req.on('end', () => { try { resolve(JSON.parse(s||'{}')); } catch { reject(Error('JSON 无效')); } });
  });
}
function derive(pin,salt) {
  return crypto.scryptSync(pin,salt,32,{N:32768,r:8,p:1,maxmem:64*1024*1024});
}
function encryptPayload(data,key,salt) {
  const iv=crypto.randomBytes(12), c=crypto.createCipheriv('aes-256-gcm',key,iv);
  const ciphertext=Buffer.concat([c.update(JSON.stringify(data),'utf8'),c.final()]);
  return {version:1,algorithm:'AES-256-GCM',salt:salt.toString('base64'),iv:iv.toString('base64'),tag:c.getAuthTag().toString('base64'),data:ciphertext.toString('base64')};
}
function decrypt(box,key) {
  const d=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(box.iv,'base64'));
  d.setAuthTag(Buffer.from(box.tag,'base64'));
  return JSON.parse(Buffer.concat([d.update(Buffer.from(box.data,'base64')),d.final()]).toString('utf8'));
}
function newSession(pin) {
  let salt,key,data,dirty=false;
  if(fs.existsSync(VAULT_FILE)) {
    const box=JSON.parse(fs.readFileSync(VAULT_FILE,'utf8'));
    salt=Buffer.from(box.salt,'base64'); key=derive(pin,salt); data=decrypt(box,key);
    if(!Array.isArray(data.accounts)) data.accounts=[];
    if(!Array.isArray(data.quarantinedAccounts)) data.quarantinedAccounts=[];
    if(!Array.isArray(data.tasks)) data.tasks=[];
    if(!Array.isArray(data.files)) data.files=[];
    if(!Array.isArray(data.folders)) data.folders=[];
    for(const f of data.files){if(!Array.isArray(f.accountIds))f.accountIds=[];if(!Array.isArray(f.tags))f.tags=[];if(!Array.isArray(f.versions))f.versions=[];if(!f.folderId)f.folderId='root';if(typeof f.favorite!=='boolean')f.favorite=false;if(!f.sha256&&f.contentBase64){f.sha256=crypto.createHash('sha256').update(Buffer.from(f.contentBase64,'base64')).digest('hex');dirty=true;}}
    const keep=[];
    for(const account of data.accounts) {
      if(isValidAccountEmail(account.email)) keep.push(account);
      else {
        data.quarantinedAccounts.push({id:crypto.randomUUID(),record:account,reason:'原记录的账号字段不是有效邮箱，已从账号队列隔离',quarantinedAt:new Date().toISOString()});
        dirty=true;
      }
    }
    if(dirty) data.accounts=keep;
  } else {
    salt=crypto.randomBytes(16); key=derive(pin,salt);
    data={accounts:[],quarantinedAccounts:[],tasks:[],files:[],folders:[],createdAt:new Date().toISOString()};
    dirty=true;
  }
  if(dirty) fs.writeFileSync(VAULT_FILE,JSON.stringify(encryptPayload(data,key,salt)),'utf8');
  return {key,salt,data};
}
function save(sess) {
  const tmp=VAULT_FILE+'.tmp';
  fs.writeFileSync(tmp,JSON.stringify(encryptPayload(sess.data,sess.key,sess.salt)));
  fs.renameSync(tmp,VAULT_FILE);
}
function recordTask(sess,task){
  if(!Array.isArray(sess.data.tasks))sess.data.tasks=[];
  sess.data.tasks.unshift({id:crypto.randomUUID(),createdAt:new Date().toISOString(),type:safeText(task.type,40),source:safeText(task.source,100),format:safeText(task.format,40),inputCount:Math.max(0,Number(task.inputCount)||0),successCount:Math.max(0,Number(task.successCount)||0),skipped:Math.max(0,Number(task.skipped)||0),status:safeText(task.status||'完成',24),detail:safeText(task.detail,160),fileId:safeText(task.fileId,80)});
  sess.data.tasks=sess.data.tasks.slice(0,200);
}
function detectInputFormat(text){
  const s=String(text||'').replace(/^\uFEFF/,'').trim();if(!s)return '空内容';
  if(s.startsWith('{')||s.startsWith('[')){try{JSON.parse(s);return 'JSON'}catch{if(s.split(/\r?\n/).filter(Boolean).every(x=>{try{JSON.parse(x);return true}catch{return false}}))return 'JSONL';return 'JSON（格式异常）'}}
  const first=s.split(/\r?\n/,1)[0];if(first.includes('\t'))return 'TSV';if(first.includes(',')&&/(email|邮箱|account|账号)/i.test(first))return 'CSV';if(first.includes('----'))return '账号分隔文本';if(first.includes('|'))return '竖线分隔文本';return 'TXT';
}
function getSession(req) {
  const t=(req.headers.authorization||'').replace(/^Bearer /,'');
  return sessions.get(t);
}
function publicFileMeta(f){return {id:f.id,name:f.name,category:f.category,format:f.format,size:f.size,mime:f.mime,createdAt:f.createdAt,updatedAt:f.updatedAt||'',folderId:f.folderId||'root',tags:Array.isArray(f.tags)?f.tags:[],accountIds:Array.isArray(f.accountIds)?f.accountIds:[],sha256:f.sha256||'',favorite:!!f.favorite,versions:(f.versions||[]).map(v=>({id:v.id,createdAt:v.createdAt,size:v.size,note:v.note||''}))};}
function publicAccounts(items) {
  return items.map(({id,email,password,secret,notes,status,createdAt,workspace,team,ip,country,node,snapshot,result,package:packageName})=>({
    id,email,hasPassword:!!password,hasTotp:!!secret,notes,status,createdAt,workspace:workspace||'',team:team||'',ip:ip||'',country:country||'',node:node||'',snapshot:snapshot||'',result:result||'',package:packageName||''
  }));
}
function splitCsvLine(line,delimiter=',') {
  const out=[]; let cur='',quoted=false;
  for(let i=0;i<line.length;i++) {
    const ch=line[i];
    if(ch==='"'&&line[i+1]==='"'&&quoted){cur+='"';i++;}
    else if(ch==='"'){quoted=!quoted;}
    else if(ch===delimiter&&!quoted){out.push(cur.trim());cur='';}
    else cur+=ch;
  }
  out.push(cur.trim()); return out;
}
function isValidAccountEmail(value) {
  const email=String(value||'').trim();
  if(email.length>254||!/^[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?(?:\.[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?)+$/i.test(email)) return false;
  const domain=email.split('@').pop().toLowerCase();
  if(['example.com','example.org','example.net','invalid.com','localhost'].includes(domain)) return false;
  return true;
}
function isPlausiblePassword(value) {
  const p=String(value||'');
  if(!p||p.length>256||/[\r\n\u0000-\u001f]/.test(p)||/[\u3400-\u9fff]/.test(p)) return false;
  if(/https?:\/\//i.test(p)||/(选择邮箱|不是谷歌|登录教程|使用说明|卡密内容|格式|点击|视频|账号登录)/i.test(p)) return false;
  return true;
}
function isPlausibleTotp(value) {
  const s=String(value||'').trim();
  if(!s) return true;
  if(/^otpauth:\/\//i.test(s)) { try { return /^[A-Z2-7]{10,64}$/i.test(new URL(s).searchParams.get('secret')||''); } catch { return false; } }
  return /^[A-Z2-7\s=-]{10,80}$/i.test(s) && s.replace(/[\s=-]/g,'').length>=10;
}
function parseImport(text,requirePassword=true) {
  const trimmed=String(text||'').replace(/^\uFEFF/,'').trim();
  if(!trimmed) return {rows:[],skipped:0,errors:[]};
  let source=[];
  const toFields=x=>[
    x.email||x.account||x.username||'',
    x.password||x.pass||'',
    x.secret||x.totp||x.twofa||x.twoFactorSecret||'',
    x.notes||x.remark||'',
    x.workspace||x.workSpace||'',
    x.team||x.teamName||'',
    x.ip||x.exitIp||x.proxyIp||'',
    x.country||'',
    x.node||x.proxyNode||'',
    x.snapshot||x.checkpoint||'',
    x.result||x.packageResult||'',
    x.package||x.plan||''
  ];
  if(trimmed.startsWith('[')||trimmed.startsWith('{')) {
    try {
      const parsed=JSON.parse(trimmed);
      const arr=Array.isArray(parsed)?parsed:(parsed.accounts||parsed.rows||parsed.data||(parsed.email||parsed.account?[parsed]:null));
      if(!Array.isArray(arr)) throw Error('JSON 中未找到账号数组或账号对象');
      source=arr.map(toFields);
    } catch(err) {
      if(trimmed.startsWith('{') && trimmed.includes('\n')) {
        source=trimmed.split(/\r?\n/).map(line=>{try{const x=JSON.parse(line);return toFields(x)}catch{return null}}).filter(Boolean);
        if(!source.length) throw err;
      } else throw err;
    }
  } else {
    source=trimmed.split(/\r?\n/).map(line=>{
      const s=line.trim();
      if(!s||/^(#|\/\/|;)/.test(s)||/^={2,}|^-{3,}|^\*{2,}/.test(s)) return null;
      if(s.includes('----')) return s.split('----').map(v=>v.trim());
      const delimiter=s.includes('\t')?'\t':s.includes('|')?'|':',';
      return splitCsvLine(s,delimiter);
    }).filter(Boolean);
  }
  const rows=[],errors=[]; let skipped=0;
  const aliases={
    email:['email','邮箱','账号','account','username'],
    password:['password','pass','密码'],
    secret:['secret','totp','2fa','2fa密钥','totp密钥','twofa'],
    notes:['notes','note','remark','备注'],
    workspace:['workspace','workspaceid','工作区','工作区id'],
    team:['team','teamname','团队'],
    ip:['ip','exitip','proxyip','出口ip'],
    country:['country','国家','地区'],
    node:['node','proxynode','节点','代理节点'],
    snapshot:['snapshot','checkpoint','快照'],
    result:['result','结果','状态结果'],
    package:['package','plan','套餐']
  };
  const header=source.length?source[0].map(v=>String(v??'').trim().toLowerCase().replace(/[ _-]/g,'')):[];
  const headerMode=header.some(v=>aliases.email.includes(v)) && (header.some(v=>aliases.workspace.includes(v)||aliases.ip.includes(v)||aliases.password.includes(v)));
  const indexFor=key=>header.findIndex(v=>aliases[key].includes(v));
  const start=headerMode?1:0;
  for(let i=start;i<source.length;i++) {
    const fields=source[i].map(v=>String(v??'').trim());
    const value=(key,fallback)=>{const ix=headerMode?indexFor(key):fallback;return ix>=0?(fields[ix]||''):'';};
    const email=(value('email',0)||'').replace(/^["']|["']$/g,'');
    const password=value('password',1),secret=value('secret',2);
    const notes=value('notes',3),workspace=value('workspace',4),team=value('team',5),ip=value('ip',6),country=value('country',7),node=value('node',8),snapshot=value('snapshot',9),result=value('result',10),packageName=value('package',11);
    if(!isValidAccountEmail(email)||(requirePassword&&!isPlausiblePassword(password))||!isPlausibleTotp(secret)) {
      skipped++; if(errors.length<12) errors.push('第 '+(i+1)+' 行：邮箱、密码或 2FA 字段不符合账号格式，已跳过'); continue;
    }
    rows.push({email,password,secret,notes,workspace,team,ip,country,node,snapshot,result,package:packageName});
  }
  return {rows,skipped,errors};
}
function totp(secret) {
  let value=String(secret||'').trim();
  if(value.toLowerCase().startsWith('otpauth://')) {
    try { value=new URL(value).searchParams.get('secret')||''; } catch {}
  }
  const clean=value.replace(/[\s=-]/g,'').toUpperCase();
  const alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits='';
  for(const ch of clean){const n=alphabet.indexOf(ch);if(n<0)throw Error('TOTP 密钥格式无效');bits+=n.toString(2).padStart(5,'0');}
  const bytes=[];for(let i=0;i+8<=bits.length;i+=8)bytes.push(parseInt(bits.slice(i,i+8),2));
  if(!bytes.length)throw Error('TOTP 密钥为空或无效');
  const counter=Math.floor(Date.now()/30000), b=Buffer.alloc(8);b.writeBigUInt64BE(BigInt(counter));
  const h=crypto.createHmac('sha1',Buffer.from(bytes)).update(b).digest(),o=h[h.length-1]&15;
  const n=(h.readUInt32BE(o)&0x7fffffff)%1000000;
  return {code:String(n).padStart(6,'0'),remaining:30-Math.floor(Date.now()/1000)%30};
}
function safeText(v,max=500){return String(v||'').trim().slice(0,max);}
const server=http.createServer(async(req,res)=>{
  try {
    const u=new URL(req.url,'http://127.0.0.1');
    if(req.headers.host&&!/^127\.0\.0\.1(:\d+)?$/.test(req.headers.host)){res.writeHead(403);return res.end('Forbidden');}
    if(req.method==='GET'&&u.pathname==='/'){
      res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'});
      return res.end(html);
    }
    if(req.method==='GET'&&u.pathname==='/authconv'){
      const authPath=path.join(__dirname,'vendor','authconv','dist','index.html');
      let authHtml=fs.readFileSync(authPath,'utf8');
      const themePatch=`<style>
:root,html[data-theme="light"]{color-scheme:light;--bg:#eaf0fc;--panel:rgba(249,252,255,.84);--panel-strong:rgba(250,252,255,.96);--panel-soft:rgba(232,240,253,.86);--text:#17243b;--muted:#6f7f98;--muted-strong:#43536c;--line:rgba(184,201,230,.68);--line-soft:rgba(205,219,240,.66);--accent:#285bd7;--accent-hover:#1f4fbf;--accent-strong:#1f4fbf;--accent-soft:#eaf1ff;--accent-glow:rgba(40,91,215,.18);--draft-bg:#f2f6fd;--draft-line:#9bb4e7;--draft-text:#465b7a;--code-bg:#f5f8ff;--code-text:#1e3557;--code-decor-bg:#eaf0fc;--code-decor-border:#d5e0f1;--drag-overlay-bg:rgba(223,234,252,.72);--drag-box-bg:rgba(249,252,255,.9);--glow-color-1:rgba(71,117,211,.14);--glow-color-2:rgba(116,133,230,.12)}
html,body{min-height:100%;background:#eaf0fc}
body{background:radial-gradient(ellipse 68% 58% at 4% 4%,rgba(177,199,255,.68) 0%,rgba(206,220,255,.35) 42%,transparent 78%),radial-gradient(ellipse 55% 60% at 96% 26%,rgba(198,214,250,.62) 0%,rgba(220,231,250,.28) 48%,transparent 82%),linear-gradient(125deg,#e6edff 0%,#f1f5fc 46%,#e8effc 100%);padding:28px 20px}
.shell{height:auto;min-height:calc(100vh - 56px);max-height:none}
.panel,.input-pane,.output-pane{border-color:rgba(184,201,230,.7)}
#sessionButton,#refreshTokenToggleContainer{display:none!important}
.local-converter-nav{width:min(1480px,100%);margin:0 auto 14px;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 14px;border:1px solid rgba(184,201,230,.72);border-radius:12px;background:rgba(249,252,255,.78);box-shadow:0 6px 20px rgba(43,72,125,.06);color:#52647f;font-size:12px}
.local-converter-nav button{border:1px solid #cbd8eb;border-radius:8px;background:#fff;color:#285bd7;padding:7px 11px;font-weight:700;cursor:pointer}
.local-converter-nav span{font-size:11px;color:#71819a}
.shell{width:min(1480px,100%);margin:0 auto;border:1px solid rgba(255,255,255,.72);border-radius:22px;padding:28px;background:linear-gradient(145deg,rgba(250,252,255,.93),rgba(226,236,252,.9));box-shadow:0 24px 65px rgba(43,72,125,.16),inset 0 1px #fff}
.header{padding:4px 2px 18px;border-bottom:1px solid rgba(162,181,214,.5);margin-bottom:20px}
.input-pane,.output-pane,.panel{border:1px solid rgba(183,200,229,.8)!important;border-radius:16px!important;box-shadow:0 12px 28px rgba(41,68,116,.1),inset 0 1px rgba(255,255,255,.9)!important}
.input-pane{background:linear-gradient(145deg,#f9fbff,#eaf1fc)!important;padding:18px!important}
.output-pane{background:linear-gradient(145deg,#f9fbff,#eaf1fc)!important;padding:18px!important}
.editor-container{border:1px solid #263c5f!important;border-radius:13px!important;overflow:hidden;box-shadow:0 10px 25px rgba(14,29,55,.18)!important}
.editor-decor{background:linear-gradient(110deg,#142541,#1c3152)!important}
.preview-section{border:1px solid #cbd9ee!important;border-radius:14px!important;overflow:hidden;box-shadow:0 8px 22px rgba(42,69,117,.1)!important}
.preview-head{background:linear-gradient(100deg,#edf3ff,#e3ecfb)!important;border-bottom:1px solid #d1def0!important;padding:13px 16px!important}
.preview{border-radius:0 0 13px 13px!important}
.format-options{gap:10px!important}
.format-option{border-radius:11px!important;border:1px solid #d2def0!important;background:linear-gradient(145deg,#fbfdff,#edf3fc)!important;min-height:72px!important;transition:transform .16s,box-shadow .16s,border-color .16s!important}
.format-option:hover{transform:translateY(-2px);box-shadow:0 7px 17px rgba(38,73,137,.1)!important}
.format-option:has(input:checked){border-color:#4e8ee3!important;box-shadow:0 0 0 2px rgba(63,126,218,.13),0 7px 18px rgba(42,91,169,.12)!important;background:linear-gradient(145deg,#eff6ff,#e4efff)!important}
button,.button{border-radius:9px!important}
.local-converter-nav{background:linear-gradient(110deg,rgba(255,255,255,.94),rgba(235,242,253,.9))}
html[data-theme="dark"]{color-scheme:dark;--bg:#0c1424;--panel:rgba(25,39,62,.96);--panel-strong:rgba(21,33,54,.98);--panel-soft:rgba(27,43,68,.94);--text:#e5edff;--muted:#9baac2;--muted-strong:#c1cee3;--line:rgba(63,83,119,.8);--line-soft:rgba(55,75,110,.72);--accent:#79a1ff;--accent-hover:#91b2ff;--accent-strong:#9dbaff;--accent-soft:#20365b;--accent-glow:rgba(83,128,220,.22);--draft-bg:#17263e;--draft-line:#526f9e;--draft-text:#c1d2ef;--code-bg:#0d1728;--code-text:#dce8ff;--code-decor-bg:#182944;--code-decor-border:#344967;--drag-overlay-bg:rgba(13,23,40,.82);--drag-box-bg:rgba(24,41,68,.92);--glow-color-1:rgba(72,112,194,.18);--glow-color-2:rgba(80,92,180,.16)}
html[data-theme="dark"],html[data-theme="dark"] body{background:#0c1424!important;color:#e5edff}
html[data-theme="dark"] body{background:radial-gradient(ellipse 65% 55% at 8% 0%,rgba(48,76,139,.44),transparent 72%),radial-gradient(ellipse 55% 60% at 95% 28%,rgba(55,66,126,.34),transparent 76%),linear-gradient(125deg,#0b1220,#111b2d 52%,#0c1526)!important}
html[data-theme="dark"] .shell{background:linear-gradient(145deg,rgba(20,32,52,.96),rgba(13,23,40,.97));border-color:#304564;box-shadow:0 24px 65px rgba(0,0,0,.28),inset 0 1px rgba(255,255,255,.04)}
html[data-theme="dark"] .input-pane,html[data-theme="dark"] .output-pane,html[data-theme="dark"] .panel{background:linear-gradient(145deg,#1a2942,#142139)!important;border-color:#344967!important}
html[data-theme="dark"] .preview-section{border-color:#344967!important}
html[data-theme="dark"] .preview-head{background:linear-gradient(100deg,#1b2d49,#17243a)!important;border-color:#344967!important}
html[data-theme="dark"] .format-option{background:linear-gradient(145deg,#1a2942,#142139)!important;border-color:#354967!important;color:#dce7ff!important}
html[data-theme="dark"] .format-option:has(input:checked){background:linear-gradient(145deg,#233b65,#1b3154)!important;border-color:#6d96e7!important}
html[data-theme="dark"] .local-converter-nav{background:rgba(23,37,60,.92);border-color:#344967;color:#dce7ff}
html[data-theme="dark"] .local-converter-nav span{color:#9baac2}
</style>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop stop-color='%23163e78'/%3E%3Cstop offset='1' stop-color='%234d80e8'/%3E%3C/linearGradient%3E%3C/defs%3E%3Crect width='64' height='64' rx='17' fill='url(%23g)'/%3E%3Cpath d='M14 45V19h7l11 14 11-14h7v26h-8V31L32 43 22 31v14z' fill='white'/%3E%3C/svg%3E">
<script>
try{const k='authconv.preferences.v1';const p=JSON.parse(localStorage.getItem(k)||'{}');if(!p.themeMode)p.themeMode='light';if(!p.locale)p.locale='zh';p.verifyTokens=true;p.allowSyntheticIdToken=false;p.includeRefreshToken=false;localStorage.setItem(k,JSON.stringify(p));}catch{}
document.title='MoyanTools · OAuth 凭据格式转换';
</script>`;
      authHtml=authHtml.replace('</head>',themePatch+'</head>');
      authHtml=authHtml.replace('<main class="shell">','<div class="local-converter-nav"><button type="button" onclick="window.parent.document.querySelector(\'[data-tab=accounts]\').click()">← 返回 MoyanTools</button><span>本地文件转换 · 默认离线验真 · 不获取浏览器 Session</span></div><main class="shell">');
      res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'self' data: blob:; script-src 'self' 'unsafe-inline' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; worker-src 'self' blob:; connect-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'"});
      return res.end(authHtml);
    }
    if(req.method==='GET'&&u.pathname==='/api/state')return json(res,200,{exists:fs.existsSync(VAULT_FILE)});
    if(req.method==='GET'&&u.pathname.startsWith('/fonts/')){
      const name=path.basename(u.pathname);
      if(!['Geist-latin-wght.woff2','GeistMono-latin-wght.woff2'].includes(name))return json(res,404,{error:'Not found'});
      const fp=path.join(__dirname,'assets','fonts',name);
      res.writeHead(200,{'Content-Type':'font/woff2','Cache-Control':'public, max-age=86400'});
      return fs.createReadStream(fp).pipe(res);
    }
    if(req.method==='POST'&&u.pathname==='/api/unlock'){
      const b=await readBody(req);
      if(typeof b.password!=='string'||!/^\d{4}$/.test(b.password))return json(res,400,{error:'请输入恰好 4 位数字 PIN'});
      try {
        const s=newSession(b.password),token=crypto.randomBytes(32).toString('hex');
        sessions.set(token,s);
        return json(res,200,{token,accounts:publicAccounts(s.data.accounts),quarantineCount:s.data.quarantinedAccounts.length});
      } catch { return json(res,401,{error:'PIN 不正确，或保险库文件损坏'}); }
    }
    const sess=getSession(req);
    if(!sess)return json(res,401,{error:'保险库已锁定，请重新解锁'});
    const b=await readBody(req);
    if(u.pathname==='/api/lock'){
      sessions.delete((req.headers.authorization||'').replace(/^Bearer /,''));
      return json(res,200,{ok:true});
    }
    if(u.pathname==='/api/list')return json(res,200,{accounts:publicAccounts(sess.data.accounts)});
    if(u.pathname==='/api/account-files'){const a=sess.data.accounts.find(x=>x.id===b.id);if(!a)return json(res,404,{error:'账号不存在'});return json(res,200,{files:(sess.data.files||[]).filter(f=>(f.accountIds||[]).includes(a.id)).map(publicFileMeta)});}
    if(u.pathname==='/api/tasks')return json(res,200,{tasks:(sess.data.tasks||[])});
    if(u.pathname==='/api/files'){
      if(req.method==='GET')return json(res,200,{files:(sess.data.files||[]).map(publicFileMeta)});
      if(req.method==='POST'){
        if(!Array.isArray(sess.data.files))sess.data.files=[];
        const name=path.basename(safeText(b.name,180)).replace(/[\\/:*?\"<>|]/g,'_');
        const content=String(b.contentBase64||'');
        if(!name||!content)return json(res,400,{error:'文件名或内容为空'});
        if(!/^[A-Za-z0-9+/]*={0,2}$/.test(content))return json(res,400,{error:'文件编码无效'});
        const bytes=Buffer.from(content,'base64');
        const ext=path.extname(name).toLowerCase();
        if(!['.json','.jsonl','.csv','.tsv','.txt','.md','.log','.zip'].includes(ext))return json(res,415,{error:'仅支持 JSON / JSONL / CSV / TSV / TXT / MD / LOG / ZIP'});
        if(bytes.length>2*1024*1024)return json(res,413,{error:'单个文件最大 2 MB'});
        const sha256=crypto.createHash('sha256').update(bytes).digest('hex');
        const duplicate=(sess.data.files||[]).find(f=>f.sha256===sha256);
        if(duplicate)return json(res,409,{error:'检测到重复文件：'+duplicate.name,duplicateId:duplicate.id});
        if(sess.data.files.length>=100)return json(res,413,{error:'文件中心最多保存 100 个文件'});
        const category=['待整理','账号导入','转换结果','加密备份','其他'].includes(b.category)?b.category:'待整理';
        const text=bytes.toString('utf8');
        const totalSize=(sess.data.files||[]).reduce((n,f)=>n+(Number(f.size)||0),0);if(totalSize+bytes.length>20*1024*1024)return json(res,413,{error:'文件中心总容量上限为 20 MB'});
        const format=({'.json':'JSON','.jsonl':'JSONL','.csv':'CSV','.tsv':'TSV','.txt':'TXT','.md':'Markdown','.log':'LOG','.zip':'ZIP'})[ext]||detectInputFormat(text);
        const accountIds=Array.isArray(b.accountIds)?b.accountIds.filter(id=>sess.data.accounts.some(a=>a.id===id)):[];
        const folderId=(sess.data.folders||[]).some(f=>f.id===b.folderId)?b.folderId:'root';
        const tags=Array.isArray(b.tags)?[...new Set(b.tags.map(x=>safeText(x,24)).filter(Boolean))].slice(0,12):[];
        const item={id:crypto.randomUUID(),name,category,format,size:bytes.length,sha256,mime:safeText(b.mime||'application/octet-stream',100),createdAt:new Date().toISOString(),contentBase64:bytes.toString('base64'),accountIds,tags,folderId,versions:[]};
        sess.data.files.unshift(item);recordTask(sess,{type:'文件归档',source:name,format,inputCount:1,successCount:1,skipped:0,detail:'已加密保存至本地文件中心',fileId:item.id});save(sess);
        return json(res,201,{file:{id:item.id,name:item.name,category:item.category,format:item.format,size:item.size,mime:item.mime,createdAt:item.createdAt},count:sess.data.files.length});
      }
    }
    if(u.pathname==='/api/folders'){
      if(req.method==='GET')return json(res,200,{folders:sess.data.folders||[]});
      if(req.method==='POST'){
        if(!Array.isArray(sess.data.folders))sess.data.folders=[];
        const name=safeText(b.name,48);if(!name)return json(res,400,{error:'文件夹名称不能为空'});
        if(sess.data.folders.some(f=>f.name.toLowerCase()===name.toLowerCase()))return json(res,409,{error:'文件夹名称已存在'});
        const folder={id:crypto.randomUUID(),name,parentId:(sess.data.folders.some(f=>f.id===b.parentId)?b.parentId:'root'),createdAt:new Date().toISOString()};sess.data.folders.push(folder);save(sess);return json(res,201,{folder,folders:sess.data.folders});
      }
    }
    if(u.pathname==='/api/folders/update'){
      const f=sess.data.folders.find(x=>x.id===b.id);if(!f)return json(res,404,{error:'文件夹不存在'});
      if('name' in b){const name=safeText(b.name,48);if(!name)return json(res,400,{error:'名称不能为空'});if(sess.data.folders.some(x=>x.id!==f.id&&x.name.toLowerCase()===name.toLowerCase()))return json(res,409,{error:'同名文件夹已存在'});f.name=name;}
      if('parentId' in b){const parent=b.parentId==='root'?null:sess.data.folders.find(x=>x.id===b.parentId);if(b.parentId!=='root'&&!parent)return json(res,400,{error:'父文件夹不存在'});let cur=parent;while(cur){if(cur.id===f.id)return json(res,400,{error:'不能将文件夹移动到自身或其子目录'});cur=sess.data.folders.find(x=>x.id===cur.parentId)}f.parentId=parent?parent.id:'root';}
      save(sess);return json(res,200,{folder:f,folders:sess.data.folders});
    }
    if(u.pathname==='/api/tags/rename'){
      const from=safeText(b.from,24),to=safeText(b.to,24);if(!from||!to)return json(res,400,{error:'标签名称不能为空'});let changed=0;for(const f of sess.data.files||[])if((f.tags||[]).includes(from)){f.tags=[...new Set(f.tags.map(t=>t===from?to:t))].slice(0,12);changed++}save(sess);return json(res,200,{changed});
    }
    if(u.pathname==='/api/folders/delete'){
      const folder=sess.data.folders.find(f=>f.id===b.id);if(!folder)return json(res,404,{error:'文件夹不存在'});
      if(sess.data.folders.some(f=>f.parentId===folder.id))return json(res,409,{error:'请先移动或删除子文件夹'});
      for(const f of sess.data.files)if(f.folderId===folder.id)f.folderId='root';sess.data.folders=sess.data.folders.filter(f=>f.id!==folder.id);save(sess);return json(res,200,{folders:sess.data.folders});
    }
    if(u.pathname==='/api/files/update'){
      const f=sess.data.files.find(x=>x.id===b.id);if(!f)return json(res,404,{error:'文件不存在'});
      if('name' in b){const n=path.basename(safeText(b.name,180)).replace(/[\\/:*?\"<>|]/g,'_');if(!n)return json(res,400,{error:'文件名无效'});f.name=n;}
      if('folderId' in b){if(b.folderId!=='root'&&!sess.data.folders.some(x=>x.id===b.folderId))return json(res,400,{error:'文件夹不存在'});f.folderId=b.folderId;}
      if('tags' in b){if(!Array.isArray(b.tags))return json(res,400,{error:'标签格式无效'});f.tags=[...new Set(b.tags.map(x=>safeText(x,24)).filter(Boolean))].slice(0,12);}if('favorite' in b)f.favorite=!!b.favorite;
      if('accountIds' in b){if(!Array.isArray(b.accountIds))return json(res,400,{error:'账号关联格式无效'});f.accountIds=[...new Set(b.accountIds.filter(id=>sess.data.accounts.some(a=>a.id===id)))];}
      f.updatedAt=new Date().toISOString();save(sess);return json(res,200,{file:publicFileMeta(f),files:sess.data.files.map(publicFileMeta)});
    }
    if(u.pathname==='/api/files/version'){ 
      const f=sess.data.files.find(x=>x.id===b.id);if(!f)return json(res,404,{error:'文件不存在'});
      if(!Array.isArray(f.versions))f.versions=[];
      if(b.action==='list')return json(res,200,{versions:f.versions.map(({contentBase64,...v})=>v)});
      if(b.action==='replace'){
        const raw=String(b.contentBase64||'');if(!/^[A-Za-z0-9+/]*={0,2}$/.test(raw))return json(res,400,{error:'文件内容编码无效'});
        const bytes=Buffer.from(raw,'base64');if(bytes.length>2*1024*1024)return json(res,413,{error:'单文件最大 2 MB'});
        if(f.versions.length>=10)f.versions.shift();
        f.versions.push({id:crypto.randomUUID(),createdAt:new Date().toISOString(),size:f.size,contentBase64:f.contentBase64,note:safeText(b.note||'修改前自动保存',100)});
        f.contentBase64=bytes.toString('base64');f.size=bytes.length;f.updatedAt=new Date().toISOString();save(sess);return json(res,200,{ok:true,versions:f.versions.map(({contentBase64,...v})=>v)});
      }
      if(b.action==='restore'){
        const v=f.versions.find(x=>x.id===b.versionId);if(!v)return json(res,404,{error:'历史版本不存在'});
        if(f.versions.length>=10)f.versions.shift();f.versions.push({id:crypto.randomUUID(),createdAt:new Date().toISOString(),size:f.size,contentBase64:f.contentBase64,note:'恢复前自动保存'});
        f.contentBase64=v.contentBase64;f.size=v.size;f.updatedAt=new Date().toISOString();save(sess);return json(res,200,{ok:true,size:f.size});
      }
      return json(res,400,{error:'版本操作无效'});
    }
    if(u.pathname==='/api/files/category'){
      const allowed=['待整理','账号导入','转换结果','加密备份','其他'];if(!allowed.includes(b.category))return json(res,400,{error:'分类无效'});
      const ids=Array.isArray(b.ids)?b.ids:[b.id];let changed=0;for(const f of sess.data.files||[])if(ids.includes(f.id)){f.category=b.category;changed++}save(sess);return json(res,200,{changed,files:(sess.data.files||[]).map(publicFileMeta)});
    }
    if(u.pathname==='/api/files/delete'){
      const ids=Array.isArray(b.ids)?b.ids:[b.id];const before=(sess.data.files||[]).length;sess.data.files=(sess.data.files||[]).filter(f=>!ids.includes(f.id));const deleted=before-sess.data.files.length;if(deleted){recordTask(sess,{type:'文件删除',source:'文件中心',format:'本地文件',inputCount:deleted,successCount:deleted,skipped:0,detail:'删除 '+deleted+' 个归档文件'});save(sess)}return json(res,200,{deleted,files:(sess.data.files||[]).map(publicFileMeta)});
    }
    if(u.pathname==='/api/files/preview'){const f=(sess.data.files||[]).find(x=>x.id===b.id);if(!f)return json(res,404,{error:'文件不存在'});if(f.format==='ZIP'||f.size>512*1024)return json(res,415,{error:'该文件不支持在线预览或超过 512 KB'});const text=Buffer.from(f.contentBase64,'base64').toString('utf8');if(text.includes('\u0000'))return json(res,415,{error:'二进制文件不支持预览'});return json(res,200,{name:f.name,format:f.format,text:text.slice(0,120000)});}
    if(u.pathname==='/api/files/download'){
      const f=(sess.data.files||[]).find(x=>x.id===b.id);if(!f)return json(res,404,{error:'文件不存在'});recordTask(sess,{type:'文件下载',source:f.name,format:f.format,inputCount:1,successCount:1,skipped:0,detail:'从加密文件中心下载'});save(sess);return json(res,200,{name:f.name,mime:f.mime,contentBase64:f.contentBase64});
    }
    if(u.pathname==='/api/files/reprocess'){
      const f=(sess.data.files||[]).find(x=>x.id===b.id);if(!f)return json(res,404,{error:'归档文件不存在或已删除'});if(!['JSON','JSONL','CSV','TSV','TXT','账号分隔文本','竖线分隔文本'].includes(f.format))return json(res,400,{error:'该文件类型暂不支持账号字段重新识别'});
      const text=Buffer.from(f.contentBase64,'base64').toString('utf8');const parsed=parseImport(text,false);const rows=parsed.rows.map(a=>({email:a.email,notes:a.notes||'',workspace:a.workspace||'',team:a.team||'',ip:a.ip||'',country:a.country||'',node:a.node||'',snapshot:a.snapshot||'',result:a.result||'',package:a.package||''}));
      recordTask(sess,{type:'重新识别',source:f.name,format:f.format,inputCount:rows.length+parsed.skipped,successCount:rows.length,skipped:parsed.skipped,detail:'仅预览，不自动导入账号',fileId:f.id});save(sess);return json(res,200,{name:f.name,detectedFormat:f.format,valid:rows.length,skipped:parsed.skipped,errors:parsed.errors,rows});
    }
    if(u.pathname==='/api/task-log'){
      recordTask(sess,{type:b.type,source:b.source,format:b.format,inputCount:b.inputCount,successCount:b.successCount,skipped:b.skipped,status:b.status,detail:b.detail,fileId:b.fileId});save(sess);return json(res,200,{ok:true,tasks:sess.data.tasks});
    }
    if(u.pathname==='/api/tasks/clear'){
      sess.data.tasks=[];save(sess);return json(res,200,{ok:true,tasks:[]});
    }
    if(u.pathname==='/api/preview'){
      const parsed=parseImport(b.text||'');
      return json(res,200,{valid:parsed.rows.length,skipped:parsed.skipped,errors:parsed.errors,detectedFormat:detectInputFormat(b.text||'')});
    }
    if(u.pathname==='/api/convert-preview'){
      const parsed=parseImport(b.text||'',false);
      const rows=parsed.rows.map(a=>({email:a.email,notes:a.notes||'',workspace:a.workspace||'',team:a.team||'',ip:a.ip||'',country:a.country||'',node:a.node||'',snapshot:a.snapshot||'',result:a.result||'',package:a.package||''}));
      recordTask(sess,{type:'格式识别',source:'粘贴内容 / 文件',format:detectInputFormat(b.text||''),inputCount:rows.length+parsed.skipped,successCount:rows.length,skipped:parsed.skipped});save(sess);
      return json(res,200,{valid:rows.length,skipped:parsed.skipped,errors:parsed.errors,rows,detectedFormat:detectInputFormat(b.text||''),notice:'通用格式只导出非秘密元数据；密码、2FA 种子和会话令牌不会进入明文转换文件。'});
    }
    if(u.pathname==='/api/convert-vault'){
      const rows=sess.data.accounts.map(a=>({email:a.email,notes:a.notes||'',workspace:a.workspace||'',team:a.team||'',ip:a.ip||'',country:a.country||'',node:a.node||'',snapshot:a.snapshot||'',result:a.result||'',package:a.package||''}));
      recordTask(sess,{type:'读取保险库',source:'本地保险库',format:'内部数据',inputCount:rows.length,successCount:rows.length,skipped:0});save(sess);
      return json(res,200,{valid:rows.length,skipped:0,errors:[],rows,detectedFormat:'本地保险库',notice:'已从当前保险库读取非秘密元数据；密码、2FA 种子和会话令牌已排除。'});
    }
    if(u.pathname==='/api/import'){
      const parsed=parseImport(b.text||'');let added=0,duplicates=0;
      for(const a of parsed.rows){
        if(sess.data.accounts.some(x=>x.email.toLowerCase()===a.email.toLowerCase())){duplicates++;continue;}
        sess.data.accounts.push({id:crypto.randomUUID(),email:a.email,password:a.password,secret:a.secret,notes:a.notes,status:'待处理',createdAt:new Date().toISOString(),workspace:a.workspace,team:a.team,ip:a.ip,country:a.country,node:a.node,snapshot:a.snapshot,result:a.result,package:a.package});added++;
      }
      recordTask(sess,{type:'账号导入',source:'手动粘贴 / 文件导入',format:detectInputFormat(b.text||''),inputCount:parsed.rows.length+parsed.skipped,successCount:added,skipped:parsed.skipped+duplicates,detail:'重复账号 '+duplicates+' 条'});
      save(sess);
      return json(res,200,{added,skipped:parsed.skipped,duplicates,errors:parsed.errors,accounts:publicAccounts(sess.data.accounts)});
    }
    if(u.pathname==='/api/add'){
      if(!isValidAccountEmail(b.email))return json(res,400,{error:'请输入有效邮箱地址'});
      sess.data.accounts.push({id:crypto.randomUUID(),email:safeText(b.email,320),password:String(b.password||''),secret:String(b.secret||''),notes:safeText(b.notes),workspace:safeText(b.workspace,180),team:safeText(b.team,180),ip:safeText(b.ip,80),country:safeText(b.country,80),node:safeText(b.node,180),snapshot:safeText(b.snapshot,120),result:safeText(b.result,180),package:safeText(b.package,120),status:'待处理',createdAt:new Date().toISOString()});
      recordTask(sess,{type:'单条添加',source:'手动录入',format:'账号记录',inputCount:1,successCount:1,skipped:0});save(sess);return json(res,200,{accounts:publicAccounts(sess.data.accounts)});
    }
    if(u.pathname==='/api/update-meta'){
      const a=sess.data.accounts.find(x=>x.id===b.id);if(!a)return json(res,404,{error:'账号不存在'});
      for(const k of ['workspace','team','ip','country','node','snapshot','result','package','notes'])if(k in b)a[k]=safeText(b[k],k==='notes'?500:180);
      save(sess);return json(res,200,{accounts:publicAccounts(sess.data.accounts)});
    }
    if(u.pathname==='/api/status'){
      const a=sess.data.accounts.find(x=>x.id===b.id);if(!a)return json(res,404,{error:'账号不存在'});
      if(!['待处理','已核验','需检查'].includes(b.status))return json(res,400,{error:'状态无效'});
      a.status=b.status;save(sess);return json(res,200,{accounts:publicAccounts(sess.data.accounts)});
    }
    if(u.pathname==='/api/delete'){
      sess.data.accounts=sess.data.accounts.filter(x=>x.id!==b.id);for(const f of sess.data.files||[])f.accountIds=(f.accountIds||[]).filter(id=>id!==b.id);save(sess);
      return json(res,200,{accounts:publicAccounts(sess.data.accounts)});
    }
    if(u.pathname==='/api/totps'){
      const result={},ids=Array.isArray(b.ids)?b.ids:[];
      for(const a of sess.data.accounts)if(ids.includes(a.id)&&a.secret){try{result[a.id]=totp(a.secret);}catch{result[a.id]={error:'密钥格式无效'};}}
      return json(res,200,result);
    }
    if(u.pathname==='/api/reveal'){
      const a=sess.data.accounts.find(x=>x.id===b.id);if(!a)return json(res,404,{error:'账号不存在'});
      return json(res,200,{email:a.email,password:a.password||'',secret:a.secret||'',notes:a.notes||'',workspace:a.workspace||'',team:a.team||'',ip:a.ip||'',country:a.country||'',node:a.node||'',snapshot:a.snapshot||'',result:a.result||'',package:a.package||''});
    }
    if(u.pathname==='/api/account-export'){
      const a=sess.data.accounts.find(x=>x.id===b.id);if(!a)return json(res,404,{error:'账号不存在'});
      return json(res,200,encryptPayload(a,sess.key,sess.salt));
    }
    if(u.pathname==='/api/quarantine')return json(res,200,{items:(sess.data.quarantinedAccounts||[]).map(q=>({id:q.id,reason:q.reason,preview:safeText(q.record?.email||q.record?.notes||'（无文本）',140),quarantinedAt:q.quarantinedAt}))});
    if(u.pathname==='/api/backup')return json(res,200,JSON.parse(fs.readFileSync(VAULT_FILE,'utf8')));
    if(u.pathname==='/api/backup/inspect'){
      const box=b.backup;if(!box||box.algorithm!=='AES-256-GCM'||box.salt!==sess.salt.toString('base64'))return json(res,400,{error:'备份格式无效，或不属于当前保险库 / PIN'});
      let data;try{data=decrypt(box,sess.key)}catch{return json(res,400,{error:'备份校验失败：PIN 不匹配或文件已损坏'})}
      if(!data||!Array.isArray(data.accounts)||!Array.isArray(data.files))return json(res,400,{error:'备份数据结构不完整'});
      return json(res,200,{valid:true,createdAt:data.createdAt||'',accounts:data.accounts.length,files:data.files.length,folders:(data.folders||[]).length,tasks:(data.tasks||[]).length,bytes:Buffer.byteLength(JSON.stringify(box))});
    }
    if(u.pathname==='/api/backup/restore'){
      const box=b.backup;if(!box||box.algorithm!=='AES-256-GCM'||box.salt!==sess.salt.toString('base64'))return json(res,400,{error:'备份不属于当前保险库 / PIN'});
      let data;try{data=decrypt(box,sess.key)}catch{return json(res,400,{error:'备份校验失败'})}
      if(!data||!Array.isArray(data.accounts)||!Array.isArray(data.files)||!Array.isArray(data.folders||[]))return json(res,400,{error:'备份结构不完整，已拒绝恢复'});
      if(data.accounts.some(a=>!isValidAccountEmail(a.email)))return json(res,400,{error:'备份包含无效账号记录，已拒绝覆盖'});
      if(data.files.length>100||data.files.reduce((n,f)=>n+(Number(f.size)||0),0)>20*1024*1024)return json(res,400,{error:'备份文件数量或容量超过当前限制'});
      sess.data={...data,accounts:data.accounts,files:data.files,folders:data.folders||[],tasks:Array.isArray(data.tasks)?data.tasks:[],quarantinedAccounts:Array.isArray(data.quarantinedAccounts)?data.quarantinedAccounts:[]};save(sess);recordTask(sess,{type:'备份恢复',source:'本地加密备份',format:'AES-256-GCM',inputCount:data.accounts.length+data.files.length,successCount:data.accounts.length+data.files.length,skipped:0,detail:'恢复已通过校验的保险库备份'});save(sess);return json(res,200,{ok:true,accounts:sess.data.accounts.length,files:sess.data.files.length});
    }
    return json(res,404,{error:'Not found'});
  } catch(e) { json(res,400,{error:e.message||'请求失败'}); }
});
server.listen(PORT,HOST,()=>console.log('MoyanTools Local listening at http://'+HOST+':'+PORT));
