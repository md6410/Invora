<?php
/* دفتر فاکتور — صفحه‌ی عمومی «لینک بارگذاری»: گیرنده‌ی لینک عکس یا فایل را برای ما می‌فرستد.
   - لینک مهلت، بیشترین حجم هر فایل، نوع‌های مجاز و تعداد فایل دارد؛ همه روی سرور بررسی می‌شوند (inc/upload.php).
   - فایل در تکه‌های ۱ مگابایتی می‌رود و هر تکه با کلیدِ لینک رمز می‌شود؛ قطع اینترنت فقط همان تکه را دوباره می‌فرستد.
   - با هر فایل، آی‌پی، مشخصات مرورگر و دستگاه (صفحه‌نمایش، منطقه‌ی زمانی، مدل…) رمزشده ذخیره می‌شود.
   - بدون توکن معتبر فقط صفحه‌ی خطا (۴xx) نشان داده می‌شود. */
declare(strict_types=1);
define('DF', 1);
require __DIR__ . '/inc/lib.php';

$a = (string)($_GET['a'] ?? '');
$t = (string)($_GET['t'] ?? '');
$nonce = base64_encode(random_bytes(16));

function upl_out(array $d, int $code = 200): void { df_json($d + ['ok' => $code < 400], $code); }
function upl_page_msg(string $msg, int $code): void {
    http_response_code($code);
    df_page('ارسال فایل', '<h1>ارسال فایل</h1><div class="err">' . df_h($msg) . '</div>', '', true);
    exit;
}

$o = upl_open($t);
if ($a !== '') {
    df_headers('api');
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') upl_out(['error' => 'method'], 405);
    if (!is_array($o)) upl_out(['error' => $o, 'fatal' => 1], 404);
    [$h, $l, $k] = $o;
    if (($st = upl_state($l)) !== 'active' && $a === 'init') upl_out(['error' => upl_blocked_msg($st), 'fatal' => 1], 410);
    if (!empty($l['dead']) || (($l['exp'] ?? 0) > 0 && time() > $l['exp'] + 6 * 3600)) upl_out(['error' => upl_blocked_msg(upl_state($l)), 'fatal' => 1], 410);
    if ($a === 'chunk') {
        $id = (string)($_GET['id'] ?? ''); $i = (int)($_GET['i'] ?? -1);
        if (!upl_valid_id($id)) upl_out(['error' => 'bad id'], 400);
        /* enc=b64: some hosts' firewalls refuse raw binary request bodies */
        $b64 = ($_GET['enc'] ?? '') === 'b64';
        $bin = (string)file_get_contents('php://input', false, null, 0, $b64 ? intdiv(UPL_CHUNK * 4, 3) + 64 : UPL_CHUNK + 1);
        if ($b64) { $bin = base64_decode(trim($bin), true); if ($bin === false) upl_out(['error' => 'تکه‌ی فایل خوانده نشد.'], 400); }
        if ($e = upl_put_chunk($h, $k, $id, $i, $bin)) upl_out(['error' => $e], 400);
        upl_out([]);
    }
    $in = json_decode((string)file_get_contents('php://input', false, null, 0, 200000), true);
    if (!is_array($in)) upl_out(['error' => 'bad request'], 400);
    if ($a === 'init') {
        $dev = [];
        foreach ((array)($in['dev'] ?? []) as $kk => $v) if (preg_match('/^[a-zA-Z]{1,20}$/', (string)$kk) && is_scalar($v)) $dev['d_' . $kk] = mb_substr((string)$v, 0, 200);
        $dev = array_slice($dev, 0, 30);
        $meta = ['sender' => mb_substr(trim((string)($in['sender'] ?? '')), 0, 120), 'note' => mb_substr(trim((string)($in['note'] ?? '')), 0, 2000),
            'lastMod' => max(0, (int)($in['lastMod'] ?? 0)), 'info' => df_client_info() + $dev];
        $r = upl_begin($h, $l, $k, (string)($in['name'] ?? ''), (int)($in['size'] ?? 0), $meta);
        if (is_string($r)) { df_share_log($h, 'up_refused', ['why' => $r, 'name' => (string)($in['name'] ?? '')] + $dev); upl_out(['error' => $r], 400); }
        df_share_log($h, 'up_start', ['name' => (string)($in['name'] ?? ''), 'size' => (int)($in['size'] ?? 0)] + $dev);
        upl_out($r);
    }
    if ($a === 'log') { /* خطای ارسال در مرورگر فرستنده، برای «گزارش» لینک (عیب‌یابی گوشی‌ها) */
        $c = fn($k, $n) => mb_substr(trim((string)($in[$k] ?? '')), 0, $n);
        df_share_log($h, 'up_err', ['msg' => $c('msg', 300), 'name' => $c('name', 160), 'b64' => (int)!empty($in['b64']), 'net' => $c('net', 10), 'online' => (int)!empty($in['online']), 'hidden' => (int)!empty($in['hidden'])]);
        upl_out([]);
    }
    if ($a === 'abort') { /* ارسالِ ناتمامی که فرستنده رها کرد، جای تعداد مجاز را نگیرد */
        $id = (string)($in['id'] ?? '');
        $f = upl_valid_id($id) ? (upl_db()['files'][$id] ?? null) : null;
        if ($f && ($f['l'] ?? '') === $h && empty($f['done'])) upl_file_delete($id);
        upl_out([]);
    }
    if ($a === 'done') {
        $id = (string)($in['id'] ?? '');
        if (!upl_valid_id($id)) upl_out(['error' => 'bad id'], 400);
        $r = upl_finish($h, $id);
        if (is_string($r)) upl_out(['error' => $r], 400);
        if (is_array($r)) upl_out(['error' => 'بخشی از فایل نرسیده است.', 'missing' => $r['missing']], 409);
        $f = upl_db()['files'][$id] ?? [];
        $m = $f ? upl_file_meta($f, $k) : [];
        df_share_log($h, 'upload', ['name' => (string)($m['name'] ?? ''), 'size' => (int)($f['size'] ?? 0)] + array_filter((array)($m['info'] ?? []), fn($x) => strncmp((string)$x, 'd_', 2) === 0, ARRAY_FILTER_USE_KEY));
        upl_out(['left' => ($l['maxn'] ?? 0) > 0 ? max(0, (int)$l['maxn'] - (int)(upl_db()['links'][$h]['n'] ?? 0)) : -1]);
    }
    upl_out(['error' => 'bad action'], 400);
}

df_headers('share', $nonce);
header('Accept-CH: Sec-CH-UA-Model, Sec-CH-UA-Platform-Version, Sec-CH-UA-Full-Version-List, Sec-CH-UA-Arch, Sec-CH-UA-Bitness, Device-Memory');
if (!is_array($o)) upl_page_msg($o, 404);
[$h, $l, $k] = $o;
if (($st = upl_state($l)) !== 'active') { df_share_log($h, 'blocked', ['why' => $st]); upl_page_msg(upl_blocked_msg($st), 410); }
df_share_log($h, 'open');

$msg = upl_msg($l, $t);
$exts = array_values((array)($l['exts'] ?? []));
$maxb = (int)($l['maxb'] ?? 0) ?: UPL_MAX;
$left = ($l['maxn'] ?? 0) > 0 ? max(0, (int)$l['maxn'] - (int)($l['n'] ?? 0)) : -1;
$accept = $exts ? implode(',', array_map(fn($e) => '.' . $e, $exts)) : '';
$cfg = ['t' => $t, 'maxb' => $maxb, 'exts' => $exts, 'left' => $left, 'chunk' => UPL_CHUNK];
$rules = '<ul class="rules"><li>بیشترین حجم هر فایل: <b>' . df_h(gal_fmt_size($maxb)) . '</b></li>'
    . '<li>نوع فایل: <b dir="auto">' . ($exts ? df_h(implode('، ', $exts)) : 'همه‌ی نوع‌ها') . '</b></li>'
    . ($left >= 0 ? '<li>تعداد فایل: <b>' . df_fa_num((string)$left) . '</b> فایل دیگر</li>' : '')
    . (($l['exp'] ?? 0) > 0 ? '<li>مهلت ارسال: تا <b>' . df_h(df_fa_num(upl_jdate((int)$l['exp']))) . '</b></li>' : '') . '</ul>';

$js = <<<'JS'
(function(){var C=JSON.parse(document.getElementById('cfg').textContent),f=document.getElementById('uf'),inp=document.getElementById('files'),list=document.getElementById('list'),btn=document.getElementById('go'),info=document.getElementById('info'),warn=document.getElementById('warn');
var dev={};try{var n=navigator,s=screen;dev.scr=s.width+'x'+s.height;dev.dpr=window.devicePixelRatio;dev.vp=innerWidth+'x'+innerHeight;dev.depth=s.colorDepth;dev.tz=Intl.DateTimeFormat().resolvedOptions().timeZone;dev.tzo=new Date().getTimezoneOffset();dev.langs=(n.languages||[n.language]).join(',');dev.plat=n.platform;dev.cores=n.hardwareConcurrency;dev.mem=n.deviceMemory;dev.touch=n.maxTouchPoints;var c=n.connection;if(c){dev.net=c.effectiveType;dev.dl=c.downlink}dev.orient=(s.orientation||{}).type;
 if(n.userAgentData&&n.userAgentData.getHighEntropyValues)n.userAgentData.getHighEntropyValues(['model','platformVersion','fullVersionList','architecture']).then(function(v){dev.model=v.model;dev.platform=v.platform;dev.platformVer=v.platformVersion;dev.mobile=v.mobile;dev.arch=v.architecture;dev.brands=(v.fullVersionList||[]).map(function(b){return b.brand+' '+b.version}).join(', ')})}catch(e){}
var MOBILE=/Mobi|Android|iPhone|iPad/i.test(navigator.userAgent)||navigator.maxTouchPoints>1,PAR=MOBILE?2:3,STALL=30000,LOGMAX=12,logged=0;
function fa(x){return String(x).replace(/\d/g,function(d){return '۰۱۲۳۴۵۶۷۸۹'[d]})}
function sz(b){return b>=1048576?fa((b/1048576).toFixed(1))+' مگابایت':fa(Math.max(1,Math.round(b/1024)))+' کیلوبایت'}
function ext(n){var i=n.lastIndexOf('.');return i>0?n.slice(i+1).toLowerCase():''}
var q=[],b64=false,netFails=0,left=C.left,busy=false,lock=null;
function row(file){var d=document.createElement('div');d.className='it';d.innerHTML='<div class="nm"></div><div class="pg"><i></i></div><small class="st"></small>';var nm=d.querySelector('.nm'),bd=document.createElement('bdi');bd.textContent=file.name;nm.appendChild(bd);nm.appendChild(document.createTextNode(' — '+sz(file.size)));list.appendChild(d);return d}
function check(file){var e=ext(file.name);if(C.exts.length&&C.exts.indexOf(e)<0)return 'این نوع فایل مجاز نیست (مجاز: '+C.exts.join('، ')+').';if(!file.size)return 'فایل خالی است.';if(file.size>C.maxb)return 'حجم فایل بیشتر از '+sz(C.maxb)+' است.';return ''}
inp.addEventListener('change',function(){list.innerHTML='';q=[];info.textContent='';[].forEach.call(inp.files,function(file){var r=row(file),er=check(file);if(er){r.classList.add('bad');r.querySelector('.st').textContent=er}else q.push({file:file,row:r})});
 if(left>=0&&q.length>left){info.textContent='فقط '+fa(left)+' فایل دیگر می‌توانید بفرستید؛ بقیه فرستاده نمی‌شوند.';q.slice(left).forEach(function(j){j.row.classList.add('bad');j.row.querySelector('.st').textContent='بیشتر از تعداد مجاز'});q=q.slice(0,left)}
 btn.disabled=!q.length;btn.textContent='ارسال'});
function url(a,qs){return 'u.php?t='+encodeURIComponent(C.t)+'&a='+a+(qs||'')}
/* XHR, not fetch: upload progress inside a piece, and a request that stops moving for 30 s is cut and retried
   (on mobile networks a request can hang forever without any error, e.g. when the phone switches network) */
function xhr(a,body,qs,raw,onp){return new Promise(function(res,rej){var x=new XMLHttpRequest(),last=Date.now(),t;x.open('POST',url(a,qs));
 x.setRequestHeader('Content-Type',raw?(b64?'text/plain':'application/octet-stream'):'application/json');
 function stop(){clearInterval(t)}t=setInterval(function(){if(Date.now()-last>STALL){stop();x.abort();rej(new Error('اتصال بی‌پاسخ ماند'))}},3000);
 if(x.upload)x.upload.onprogress=function(e){last=Date.now();if(onp)onp(e.loaded)};x.onprogress=function(){last=Date.now()};
 x.onload=function(){stop();var j;try{j=JSON.parse(x.responseText)}catch(e){j={ok:false,error:'HTTP '+x.status}}j.status=x.status;res(j)};
 x.onerror=function(){stop();rej(new Error('خطای شبکه'))};x.onabort=function(){stop()};x.send(raw?body:JSON.stringify(body))})}
function jpost(a,body){var t=0;function go(){return xhr(a,body).catch(function(e){if(++t>5)throw e;return wait(2000*t).then(go)})}return go()}
function report(job,msg){if(logged++>=LOGMAX)return;var c=navigator.connection||{};xhr('log',{id:job&&job.id||'',name:job?job.file.name:'',msg:String(msg).slice(0,300)+(job&&job.file?' [type '+(job.file.type||'?')+']':''),b64:b64?1:0,net:c.effectiveType||'',online:navigator.onLine?1:0,hidden:document.hidden?1:0}).catch(function(){})}
function wait(ms){return new Promise(function(r){setTimeout(r,ms)})}
function online(){return navigator.onLine?Promise.resolve():new Promise(function(r){window.addEventListener('online',function(){r()},{once:true})})}
function limit(pr,ms,msg){return new Promise(function(res,rej){var t=setTimeout(function(){rej(new Error(msg))},ms);pr.then(function(v){clearTimeout(t);res(v)},function(e){clearTimeout(t);rej(e)})})}
function frRead(blob){return new Promise(function(res,rej){var fr=new FileReader();fr.onload=function(){res(fr.result)};fr.onerror=function(){rej(fr.error||new Error('FileReader'))};fr.readAsArrayBuffer(blob)})}
/* reading a picked file can hang on some phones (file providers of gallery/messenger apps): never wait forever; try the second way */
var readWay=0;
function readPiece(job,blob){var ways=[function(){return blob.arrayBuffer?blob.arrayBuffer():frRead(blob)},function(){return frRead(blob)}];
 function tryWay(k,n){return limit(ways[k](),15000,'خواندن فایل در گوشی تمام نشد').then(function(b){readWay=k;return b}).catch(function(e){report(job,'read way '+k+': '+(e&&((e.name&&e.name!=='Error'?e.name+' ':'')+(e.message||''))||e));if(n>=1)throw e;return tryWay(1-k,n+1)})}
 return tryWay(readWay,0)}
function toB64(buf){var u=new Uint8Array(buf),s='',i;for(i=0;i<u.length;i+=32768)s+=String.fromCharCode.apply(null,u.subarray(i,i+32768));return btoa(s)}
function sendPiece(job,i,tries){var st=i*C.chunk,blob=job.file.slice(st,Math.min(job.file.size,st+C.chunk));
 /* read the piece first: a photo that is only in the cloud (Google Photos, iCloud) cannot be read and must not be retried forever */
 job.stage('در حال خواندن فایل از گوشی…');
 return readPiece(job,blob).catch(function(e){throw {fatal:'گوشی اجازه‌ی خواندن این فایل را نداد. اگر عکس در Google Photos یا فضای ابری است، اول آن را در گوشی دانلود کنید (یا از برنامه‌ی «فایل‌ها» انتخاب کنید) و دوباره بفرستید.',log:'read: '+(e&&e.name||e)}})
 .then(function(buf){job.stage('در حال ارسال'+(b64?' (روش متنی)':'')+'…');return online().then(function(){var enc=b64;return xhr('chunk',enc?toB64(buf):buf,'&id='+job.id+'&i='+i+(enc?'&enc=b64':''),true,function(l){job.prog[i]=enc?l*0.75:l;job.show()})})})
 .then(function(j){
  if(j.ok){netFails=0;return}if(j.status===403&&!b64){b64=true;report(job,'403 -> b64');return sendPiece(job,i,tries)}if(j.status===404||j.status===410)throw {fatal:j.error||'این لینک دیگر فعال نیست.'};throw new Error(j.error||'HTTP '+j.status)})
 .catch(function(e){if(e&&e.fatal)throw e;job.prog[i]=0;job.show();
  /* some mobile networks drop raw binary bodies without any status: after 2 dropped pieces switch to text (base64) */
  if(!b64&&++netFails>=2){b64=true;report(job,'net fails -> b64: '+(e&&e.message))}
  if(tries===0||tries===2||tries===5)report(job,'piece '+i+' try '+tries+': '+(e&&e.message));
  if(tries>=10)throw new Error('اتصال برقرار نشد ('+(e&&e.message||'')+').');job.stage('ارسال نشد ('+(e&&e.message||'')+')؛ تلاش دوباره…');return wait(Math.min(20000,1000*Math.pow(2,tries))).then(function(){return sendPiece(job,i,tries+1)})})}
function upload(job){var r=job.row,bar=r.querySelector('.pg i'),st=r.querySelector('.st');r.classList.remove('bad','ok');job.prog={};job.done=0;
 job.st='';job.stage=function(t){job.st=t;job.show()};
 job.show=function(){var p=job.done;for(var k in job.prog)p+=job.prog[k];var pc=Math.min(99,Math.floor(p/job.file.size*100));bar.style.width=pc+'%';st.textContent=fa(pc)+'٪ — '+(p>0?sz(Math.min(p,job.file.size)):'۰')+' از '+sz(job.file.size)+(job.st?' · '+job.st:'')};
 st.textContent='در حال آماده‌سازی…';
 return jpost('init',{name:job.file.name,size:job.file.size,lastMod:job.file.lastModified||0,sender:f.sender.value,note:f.note.value,dev:dev}).then(function(j){if(!j.ok)throw {fatal:j.error||'فرستاده نشد.',nolog:1};job.id=j.id;
  var total=j.chunks,next=0;job.show();
  function worker(){if(next>=total)return Promise.resolve();var i=next++;return sendPiece(job,i,0).then(function(){delete job.prog[i];job.done+=Math.min(C.chunk,job.file.size-i*C.chunk);job.show();return worker()})}
  var ws=[];for(var w=0;w<Math.min(PAR,total);w++)ws.push(worker());
  return Promise.all(ws).then(function(){return jpost('done',{id:job.id})}).then(function(d){
   if(d.status===409&&d.missing){return Promise.all(d.missing.map(function(i){return sendPiece(job,i,0)})).then(function(){return jpost('done',{id:job.id})})}return d}).then(function(d){if(!d.ok)throw {fatal:d.error||'فرستاده نشد.'};if(d.left>=0)left=d.left;r.classList.add('ok');bar.style.width='100%';st.textContent='رسید ✓';job.sent=true})})
 .catch(function(e){r.classList.add('bad');var m=(e&&(e.fatal||e.message))||'فرستاده نشد.';st.textContent=m;if(!(e&&e.nolog))report(job,'failed: '+(e&&e.log||m));if(job.id)xhr('abort',{id:job.id}).catch(function(){});job.id=''})}
document.addEventListener('visibilitychange',function(){if(busy&&document.hidden)report(null,'page hidden during upload');warn.hidden=!(busy&&MOBILE)});
f.addEventListener('submit',function(e){e.preventDefault();if(busy||!q.length)return;busy=true;btn.disabled=true;inp.disabled=true;btn.textContent='در حال ارسال…';warn.hidden=!MOBILE;
 try{if(navigator.wakeLock)navigator.wakeLock.request('screen').then(function(l){lock=l}).catch(function(){})}catch(x){}
 var jobs=q.slice();var p=Promise.resolve();jobs.forEach(function(j){p=p.then(function(){return upload(j)})});
 p.then(function(){busy=false;warn.hidden=true;try{if(lock)lock.release()}catch(x){}lock=null;
  q=jobs.filter(function(j){return !j.sent&&j.row.classList.contains('bad')});inp.disabled=left===0;var ok=jobs.filter(function(j){return j.sent}).length;
  if(q.length&&left!==0){btn.disabled=false;btn.textContent='تلاش دوباره برای '+fa(q.length)+' فایل'}else{btn.textContent='ارسال';inp.value=''}
  info.textContent=(ok?fa(ok)+' فایل فرستاده شد. سپاس!':'')+(q.length?' '+fa(q.length)+' فایل نرسید؛ «تلاش دوباره» را بزنید.':(left===0?' تعداد فایل‌های مجاز این لینک تمام شد.':(ok?' برای فرستادن فایل دیگر، دوباره انتخاب کنید.':'')))})});
})();
JS;
$css = '<style>html,body{overflow-x:hidden}.box{width:min(560px,100%)!important;min-width:0;overflow-wrap:anywhere}label{min-width:0}input[type=file]{width:100%;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:13px}.rules{margin:0;padding-inline-start:18px;font-size:13.5px}.msg{background:#eef6f4;border-radius:10px;padding:10px 12px;white-space:pre-wrap}'
    . 'textarea{font:inherit;padding:8px 10px;border:1px solid #c9cfcb;border-radius:8px;background:#f6f7f5;width:100%;resize:vertical}input[type=file]{padding:10px;background:#fff;border-style:dashed}'
    . '.it{border:1px solid #d7dbd7;border-radius:10px;padding:8px 10px;margin-top:8px;font-size:13.5px}.it .nm{word-break:break-all}.pg{height:6px;background:#e3e6e3;border-radius:6px;overflow:hidden;margin:6px 0 2px}.pg i{display:block;height:100%;width:0;background:#1e5a55;transition:width .25s}'
    . '.it.ok .pg i{background:#2c7149}.it.ok .st{color:#2c7149;font-weight:700}.it.bad .st{color:#a8261b}.it.bad .pg{display:none}button:disabled{opacity:.55;cursor:default}#info{font-weight:700;color:#1e5a55}.warn{background:#fff4de;color:#7a4b00;border-radius:8px;padding:6px 10px;font-size:13px}'
    . '@media (prefers-color-scheme:dark){.msg{background:#1f2b29}textarea{background:#202625!important;color:#e4e8e6!important;border-color:#2e3533!important}input[type=file]{background:#202625}.it{border-color:#2e3533}.pg{background:#2e3533}#info{color:#7fd0c2}}</style>';
df_page('ارسال فایل', $css . '<h1>ارسال فایل</h1>'
    . ($msg !== '' ? '<div class="msg">' . df_h($msg) . '</div>' : '<p>با این صفحه می‌توانید عکس یا فایل را برای ما بفرستید.</p>') . $rules
    . '<form id="uf" style="display:flex;flex-direction:column;gap:10px" autocomplete="off">'
    . '<label>فایل‌ها<input id="files" type="file" multiple' . ($accept ? ' accept="' . df_h($accept) . '"' : '') . ($left === 0 ? ' disabled' : '') . '></label>'
    . '<div id="list"></div>'
    . '<label>نام شما (اختیاری)<input name="sender" maxlength="120"></label>'
    . '<label>توضیح (اختیاری)<textarea name="note" rows="2" maxlength="2000"></textarea></label>'
    . '<div id="warn" class="warn" hidden>تا پایان ارسال، این صفحه را باز نگه دارید و صفحه‌ی گوشی را خاموش نکنید.</div>'
    . '<button id="go" disabled>ارسال</button><div id="info" aria-live="polite"></div></form>'
    . '<p class="muted">فایل‌ها رمزشده نگه داشته می‌شوند. همراه هر فایل، زمان ارسال، آی‌پی و مشخصات دستگاه شما برای گیرنده ثبت می‌شود.</p>'
    . '<script type="application/json" id="cfg">' . json_encode($cfg, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP) . '</script>'
    . '<script nonce="' . $nonce . '">' . $js . '</script>', $nonce, true);

/* زمان یونیکس به تاریخ و ساعت شمسی */
function upl_jdate(int $ts): string {
    [$gy, $gm, $gd] = array_map('intval', explode('-', date('Y-m-d', $ts)));
    $g_d_m = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    $gy2 = $gm > 2 ? $gy + 1 : $gy;
    $days = 355666 + 365 * $gy + intdiv($gy2 + 3, 4) - intdiv($gy2 + 99, 100) + intdiv($gy2 + 399, 400) + $gd + $g_d_m[$gm - 1];
    $jy = -1595 + 33 * intdiv($days, 12053); $days %= 12053;
    $jy += 4 * intdiv($days, 1461); $days %= 1461;
    if ($days > 365) { $jy += intdiv($days - 1, 365); $days = ($days - 1) % 365; }
    $jm = $days < 186 ? 1 + intdiv($days, 31) : 7 + intdiv($days - 186, 30);
    $jd = 1 + ($days < 186 ? $days % 31 : ($days - 186) % 30);
    return sprintf('%04d/%02d/%02d', $jy, $jm, $jd) . ' ساعت ' . date('H:i', $ts);
}
