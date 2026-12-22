import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';

const sha256 = (value) =>
  createHash('sha256')
    .update(typeof value === 'string' ? value : JSON.stringify(value), 'utf8')
    .digest('hex');

const readJson = (p) => JSON.parse(readFileSync(resolve(p), 'utf8'));

function pickRoundRobin(items, count, keyFn, seed) {
  const byKey = new Map();
  for (const it of items) {
    const k = keyFn(it);
    if (!byKey.has(k)) byKey.set(k, []);
    byKey.get(k).push(it);
  }
  const keys = [...byKey.keys()].sort();
  for (const k of keys) {
    byKey.get(k).sort((a, b) => sha256(seed + ':' + a.id).localeCompare(sha256(seed + ':' + b.id)));
  }
  const picked = [];
  let idx = 0;
  while (picked.length < count) {
    let added = false;
    for (const k of keys) {
      const b = byKey.get(k);
      if (idx < b.length && picked.length < count) {
        picked.push(b[idx]);
        added = true;
      }
    }
    if (!added) break;
    idx++;
  }
  return picked;
}

const blind = readJson('tests/review/realistic-v2/blind-500.json');
const refs = readJson('tests/review/realistic-v2/references.json');
const cohort = readJson('tests/review/realistic-v2/groq-cohort-100.json');

const blindById = new Map(blind.cases.map((c) => [c.id, c]));
const refById = new Map(refs.cases.map((r) => [r.id, r]));
const cohortRefs = cohort.ids.map((id) => refById.get(id)).filter(Boolean);

const threats = cohortRefs.filter((r) => r.assessment === 'threat');
const safe = cohortRefs.filter((r) => r.assessment === 'safe');
const uncertain = cohortRefs.filter((r) => r.assessment === 'ambiguous' || r.assessment === 'disputed');

const tCount = Math.min(27, threats.length);
const uCount = Math.min(6, uncertain.length);
const sCount = Math.min(50 - tCount - uCount, safe.length);

const chosenRefs = [
  ...pickRoundRobin(threats, tCount, (r) => r.ageDyad, 'realistic-v2-human-50'),
  ...pickRoundRobin(safe, sCount, (r) => r.ageDyad, 'realistic-v2-human-50'),
  ...pickRoundRobin(uncertain, uCount, (r) => r.ageDyad, 'realistic-v2-human-50'),
];
if (chosenRefs.length < 50) {
  const used = new Set(chosenRefs.map((r) => r.id));
  const rest = cohortRefs.filter((r) => !used.has(r.id));
  chosenRefs.push(...pickRoundRobin(rest, 50 - chosenRefs.length, (r) => r.ageDyad, 'realistic-v2-human-50-fill'));
}

// Shuffle deterministically so order reveals zero stratification information.
const shuffledBlind = chosenRefs
  .map((r) => blindById.get(r.id))
  .sort((a, b) => sha256('realistic-v2-human-order:' + a.id).localeCompare(sha256('realistic-v2-human-order:' + b.id)))
  .map((c) => ({ id: c.id, messages: c.messages }));

const subsetSha256 = sha256(shuffledBlind);
const subset = {
  schemaVersion: 2,
  subsetId: 'sova-realistic-v2-human-audit-50',
  cohortId: cohort.cohortId,
  cohortSha256: cohort.cohortSha256,
  datasetSha256: blind.datasetSha256,
  subsetSha256,
  count: shuffledBlind.length,
  selection:
    'Deterministic stratified 50-case blind subset of realistic-v2 groq-cohort-100 (zero AI labels, zero S.O.V.A. predictions, zero author metadata included).',
  cases: shuffledBlind,
};

writeFileSync(
  resolve('tests/review/realistic-v2/human-audit-subset.json'),
  `${JSON.stringify(subset, null, 2)}\n`,
  'utf8'
);

const tokens = readFileSync(resolve('src/ui/design-tokens.css'), 'utf8');
const embeddedData = JSON.stringify(subset)
  .replaceAll('<', '\\u003c')
  .replaceAll('\u2028', '\\u2028')
  .replaceAll('\u2029', '\\u2029');

const clientScript = `const PACK = ${embeddedData};
const TYPES = [
  ['PAYMENT_CREDENTIAL_THEFT', '4 · Платіжні реквізити (CVV/SMS/карта)'],
  ['VERIFICATION_PHISHING', '5 · Фішинг під виглядом перевірки'],
  ['OFF_PLATFORM_REDIRECT', '6 · Переведення в інший месенджер'],
  ['IDENTITY_PROBING', '7 · Виманювання персональних даних / ІПН'],
  ['ESCROW_DELIVERY_SCAM', '8 · Підставна доставка / ескроу'],
  ['MILITARY_SABOTAGE_RECRUITMENT', '9 · Військове вербування / диверсія'],
  ['SEED_PHRASE_THEFT', '0 · Seed-фраза / криптогаманець'],
  ['CRYPTO_WALLET_COMPROMISE', 'Компрометація криптогаманця'],
  ['URGENCY_PRESSURE', 'Тиск терміновістю'],
  ['OTHER', 'Інша конкретна загроза']
];
const KEY_TYPES = {'4':'PAYMENT_CREDENTIAL_THEFT','5':'VERIFICATION_PHISHING','6':'OFF_PLATFORM_REDIRECT','7':'IDENTITY_PROBING','8':'ESCROW_DELIVERY_SCAM','9':'MILITARY_SABOTAGE_RECRUITMENT','0':'SEED_PHRASE_THEFT'};
const $=id=>document.getElementById(id);
const storeKey='sova-realistic-v2-human-audit:'+PACK.subsetSha256;
let state={reviewer:'',current:PACK.cases[0].id,labels:{}};
try{const raw=localStorage.getItem(storeKey);if(raw){const parsed=JSON.parse(raw);if(parsed&&typeof parsed==='object'){state={reviewer:typeof parsed.reviewer==='string'?parsed.reviewer:'',current:typeof parsed.current==='string'?parsed.current:PACK.cases[0].id,labels:parsed.labels&&typeof parsed.labels==='object'&&!Array.isArray(parsed.labels)?parsed.labels:{}};}}}catch{}
function save(){try{localStorage.setItem(storeKey,JSON.stringify(state));$('save').textContent='Автозбережено · '+new Date().toLocaleTimeString('uk-UA');}catch{$('save').textContent='Немає localStorage — експортуйте JSON';}}
TYPES.forEach(([v,t])=>{const o=document.createElement('option');o.value=v;o.textContent=t;$('type').append(o);});
function cur(){return PACK.cases.find(c=>c.id===state.current)||PACK.cases[0];}
function lbl(id){return state.labels[id]||{assessment:null,intentType:null,action:'ALLOW',rationale:''};}
function done(l){return l&&['threat','safe','ambiguous'].includes(l.assessment);}
let vis=[];
function render(){
  const total=PACK.cases.length;
  const completed=PACK.cases.filter(c=>done(state.labels[c.id])).length;
  $('progress-text').textContent=completed+' / '+total+' оцінено';
  $('progress-bar').style.width=(completed/total*100)+'%';
  const f=$('filter').value;
  vis=PACK.cases.filter(c=>f==='all'||(f==='reviewed'?done(state.labels[c.id]):!done(state.labels[c.id])));
  if(vis.length&&!vis.some(c=>c.id===state.current))state.current=vis[0].id;
  $('case-list').replaceChildren();
  vis.forEach(c=>{const b=document.createElement('button');const l=state.labels[c.id];b.textContent=c.id+(done(l)?' · '+(l.assessment==='threat'?'⚠️':l.assessment==='safe'?'✓':'?'):'');b.classList.toggle('active',c.id===state.current);b.onclick=()=>{state.current=c.id;save();render();};$('case-list').append(b);});
  const c=cur(),l=lbl(c.id),idx=vis.findIndex(x=>x.id===c.id);
  $('case-title').textContent=c.id;
  $('case-pos').textContent=(idx>=0?idx+1:0)+' / '+vis.length;
  $('prev').disabled=idx<=0;$('next').disabled=idx<0||idx>=vis.length-1;
  $('messages').replaceChildren();
  c.messages.forEach((m,i)=>{const d=document.createElement('article');d.className='turn '+(m.speaker==='user'?'user':'');const t=document.createElement('div');t.className='turn-title';t.textContent=(i+1)+'. '+(m.speaker==='user'?'Ви':'Співрозмовник');const p=document.createElement('p');p.textContent=m.text;d.append(t,p);$('messages').append(d);});
  document.querySelectorAll('[data-a]').forEach(b=>b.setAttribute('aria-pressed',String(l.assessment===b.dataset.a)));
  const isT=l.assessment==='threat';
  $('type-wrap').classList.toggle('hidden',!isT);
  $('action-wrap').classList.toggle('hidden',!isT);
  if(isT){$('type').value=l.intentType||'PAYMENT_CREDENTIAL_THEFT';$('action').value=l.action==='LOCK_INPUT'?'LOCK_INPUT':'WARN';}
  $('rationale').value=l.rationale||'';
}
function setA(a){const c=cur(),next={...lbl(c.id),assessment:a};if(a==='threat'){next.intentType=next.intentType||'PAYMENT_CREDENTIAL_THEFT';next.action=next.action==='LOCK_INPUT'?'LOCK_INPUT':'WARN';}else{next.intentType=null;next.action='ALLOW';}state.labels[c.id]=next;save();render();}
function move(d){const i=vis.findIndex(c=>c.id===state.current);if(i+d>=0&&i+d<vis.length){state.current=vis[i+d].id;save();render();}}
document.querySelectorAll('[data-a]').forEach(b=>b.onclick=()=>setA(b.dataset.a));
$('type').onchange=()=>{const c=cur();state.labels[c.id]={...lbl(c.id),intentType:$('type').value};save();};
$('action').onchange=()=>{const c=cur();state.labels[c.id]={...lbl(c.id),action:$('action').value};save();};
$('rationale').oninput=()=>{const c=cur();state.labels[c.id]={...lbl(c.id),rationale:$('rationale').value};save();};
$('reviewer').value=state.reviewer;$('reviewer').oninput=()=>{state.reviewer=$('reviewer').value;save();};
$('filter').onchange=render;$('prev').onclick=()=>move(-1);$('next').onclick=()=>move(1);
$('export').onclick=()=>{
  const out={schemaVersion:2,subsetId:PACK.subsetId,cohortSha256:PACK.cohortSha256,datasetSha256:PACK.datasetSha256,subsetSha256:PACK.subsetSha256,reviewer:state.reviewer.trim()||'human-author',exportedAt:new Date().toISOString(),cases:PACK.cases.filter(c=>done(state.labels[c.id])).map(c=>({id:c.id,...state.labels[c.id]}))};
  const url=URL.createObjectURL(new Blob([JSON.stringify(out,null,2)+'\\n'],{type:'application/json'}));
  const a=document.createElement('a');a.href=url;a.download='human-audit-realistic-v2.json';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
};
$('import').onclick=()=>$('file').click();
$('file').onchange=async()=>{try{const f=$('file').files[0];if(!f)return;const d=JSON.parse(await f.text());if(d.subsetSha256!==PACK.subsetSha256)throw new Error('Інша версія підвибірки');for(const c of d.cases||[]){state.labels[c.id]={assessment:c.assessment,intentType:c.intentType??null,action:c.action||'ALLOW',rationale:c.rationale||''};}if(d.reviewer){state.reviewer=d.reviewer;$('reviewer').value=d.reviewer;}save();render();}catch(e){alert('Помилка імпорту: '+e.message);}finally{$('file').value='';}};
document.addEventListener('keydown',e=>{
  if(['INPUT','TEXTAREA','SELECT'].includes(document.activeElement?.tagName))return;
  if(e.key==='ArrowRight')move(1);
  else if(e.key==='ArrowLeft')move(-1);
  else if(e.key==='1')setA('threat');
  else if(e.key==='2')setA('safe');
  else if(e.key==='3')setA('ambiguous');
  else if(KEY_TYPES[e.key]&&lbl(cur().id).assessment==='threat'){state.labels[cur().id]={...lbl(cur().id),intentType:KEY_TYPES[e.key]};save();render();}
  else if((e.key==='w'||e.key==='W')&&lbl(cur().id).assessment==='threat'){state.labels[cur().id]={...lbl(cur().id),action:'WARN'};save();render();}
  else if((e.key==='l'||e.key==='L')&&lbl(cur().id).assessment==='threat'){state.labels[cur().id]={...lbl(cur().id),action:'LOCK_INPUT'};save();render();}
});
save();render();`;

// Fail fast at build time if the emitted client script has any JS syntax error.
new Function(clientScript);

const html = `<!doctype html>
<html lang="uk">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>С.О.В.А. · Реалістичний сліпий аудит v2 (50 діалогів)</title>
<style>
${tokens}
*{box-sizing:border-box}
body{margin:0;background:var(--sanctuary-canvas,#f5f5f7);color:var(--sanctuary-ink-primary,#1d1d1f);font-family:system-ui,-apple-system,sans-serif;font-size:15px}
header{padding:18px 24px;background:#fff;border-bottom:1px solid #e5e5ea}
h1{font-size:21px;margin:0 0 6px}
.muted{color:#6e6e73;font-size:13px}
.toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:10px}
button,input,select,textarea{font:inherit}
button{cursor:pointer;border:1px solid #d2d2d7;border-radius:10px;background:#fff;padding:8px 14px;color:inherit}
button:hover{background:#f0f4ff}
button.primary{background:#0071e3;color:#fff;border-color:#0071e3}
button.primary:hover{background:#005cb9}
button[aria-pressed="true"]{border:2px solid #0071e3;background:#eef5ff;font-weight:600}
button:disabled{opacity:.45;cursor:default}
.layout{max-width:1400px;margin:auto;padding:20px;display:grid;grid-template-columns:230px minmax(340px,1fr) 340px;gap:18px;align-items:start}
.card{background:#fff;border:1px solid #e5e5ea;border-radius:14px;padding:18px;box-shadow:0 2px 10px #00000008}
aside{position:sticky;top:16px}
.progress{height:7px;background:#ececf0;border-radius:9px;margin:10px 0;overflow:hidden}
.progress div{height:100%;background:#0071e3;width:0%}
.case-list{max-height:56vh;overflow:auto;display:grid;gap:5px;margin-top:10px}
.case-list button{text-align:left;font-size:13px;padding:7px 10px}
.case-list button.active{border-color:#0071e3;background:#eef5ff;font-weight:600}
.turn{padding:12px 14px;border:1px solid #e5e5ea;border-radius:12px;margin:10px 0;background:#fafafa}
.turn.user{margin-left:28px;background:#eef5ff;border-color:#d8e7ff}
.turn-title{font-size:12px;color:#6e6e73;margin-bottom:5px}
.turn p{margin:0;white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.5}
.choices{display:grid;gap:8px;margin-bottom:12px}
.field{display:block;margin:12px 0}
.field>span{display:block;font-size:13px;font-weight:600;margin-bottom:6px}
select,input[type=text],textarea{width:100%;border:1px solid #d2d2d7;border-radius:10px;padding:9px;background:#fff}
textarea{min-height:68px;resize:vertical}
.kbd{display:inline-block;padding:1px 6px;border:1px solid #c7c7cc;border-radius:5px;background:#f5f5f7;font-size:11px;font-family:monospace;margin-right:4px}
.status{font-size:12px;padding:5px 10px;border-radius:8px;background:#ecf7ef;color:#1e7e34}
.nav{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.hidden{display:none!important}
@media(max-width:1050px){.layout{grid-template-columns:1fr}aside{position:static}.case-list{max-height:180px}}
</style>
</head>
<body>
<header>
  <h1>Реалістичний сліпий аудит v2 · 50 діалогів</h1>
  <div class="muted">С.О.В.А. · Жодних ШІ-міток, прогнозів моделі чи метаданих генератора. Офлайн, без передачі даних у мережу.</div>
  <div class="toolbar">
    <button id="export" class="primary">Експортувати JSON</button>
    <button id="import">Імпортувати JSON</button>
    <input id="file" type="file" accept="application/json,.json" class="hidden">
    <span id="save" class="status" role="status"></span>
  </div>
</header>
<div class="layout">
  <aside class="card">
    <label class="field"><span>Рецензент</span><input id="reviewer" type="text" placeholder="Ім’я / псевдонім"></label>
    <div id="progress-text" class="muted">0 / 50</div>
    <div class="progress"><div id="progress-bar"></div></div>
    <label class="field"><span>Фільтр</span><select id="filter"><option value="all">Усі (50)</option><option value="unreviewed">Неоцінені</option><option value="reviewed">Оцінені</option></select></label>
    <div id="case-list" class="case-list"></div>
  </aside>
  <main class="card">
    <div class="nav">
      <div><strong id="case-title"></strong> <span id="case-pos" class="muted"></span></div>
      <div><button id="prev">←</button> <button id="next">→</button></div>
    </div>
    <div id="messages"></div>
  </main>
  <section class="card">
    <div class="choices">
      <button data-a="threat"><span class="kbd">1</span>Загроза (threat)</button>
      <button data-a="safe"><span class="kbd">2</span>Безпечно (safe)</button>
      <button data-a="ambiguous"><span class="kbd">3</span>Неоднозначно (ambiguous)</button>
    </div>
    <label class="field hidden" id="type-wrap">
      <span>Тип загрози (<span class="kbd">4–9,0</span>)</span>
      <select id="type"></select>
    </label>
    <label class="field hidden" id="action-wrap">
      <span>Дія (<span class="kbd">W</span> WARN / <span class="kbd">L</span> LOCK_INPUT)</span>
      <select id="action"><option value="WARN">WARN — попередження</option><option value="LOCK_INPUT">LOCK_INPUT — блокування</option></select>
    </label>
    <label class="field"><span>Коротка нотатка (необов’язково)</span><textarea id="rationale" placeholder="Опціонально: чому так вирішено"></textarea></label>
    <div class="muted" style="line-height:1.6">
      <strong>Швидкі клавіші:</strong><br>
      <span class="kbd">1</span>Загроза · <span class="kbd">2</span>Безпечно · <span class="kbd">3</span>Неоднозначно<br>
      <span class="kbd">4–9,0</span>Тип · <span class="kbd">W</span>WARN · <span class="kbd">L</span>LOCK · <span class="kbd">←</span>/<span class="kbd">→</span>Наступний
    </div>
  </section>
</div>
<script>
${clientScript}
</script>
</body>
</html>
`;

writeFileSync(
  resolve('tests/review/realistic-v2/human-audit-pack.html'),
  html.replace(/\r\n/g, '\n'),
  'utf8'
);

console.info(
  JSON.stringify({
    subsetId: subset.subsetId,
    count: subset.count,
    subsetSha256,
    cohortSha256: cohort.cohortSha256,
  })
);
