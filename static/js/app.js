const $=id=>document.getElementById(id);
async function api(url,opts={}){const r=await fetch(url,{headers:{'Content-Type':'application/json'},...opts});const d=await r.json();if(!r.ok)throw new Error(d.error||r.statusText);return d}
const post=data=>({method:'POST',body:JSON.stringify(data)});

async function copyText(value,button){
  try{
    if(navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(value);
    else{
      const field=document.createElement('textarea');field.value=value;field.style.position='fixed';field.style.opacity='0';
      document.body.appendChild(field);field.select();const ok=document.execCommand('copy');field.remove();if(!ok)throw new Error('Copy blocked');
    }
    const old=button.textContent;button.textContent='Copied!';button.classList.add('copied');
    setTimeout(()=>{button.textContent=old;button.classList.remove('copied')},1300);
  }catch(e){button.textContent='Copy failed';setTimeout(()=>button.textContent='Copy',1300)}
}
function show(id,data){
  const target=$(id);target.replaceChildren();target.classList.remove('has-fields');
  if(data && typeof data==='object' && !Array.isArray(data)){
    const entries=Object.entries(data);
    if(entries.length){
      target.classList.add('has-fields');
      for(const [key,val] of entries){
        const row=document.createElement('div');row.className='output-field';
        const main=document.createElement('div');main.className='output-field-main';
        const label=document.createElement('span');label.className='output-field-label';label.textContent=key.replace(/[_-]/g,' ');
        const value=document.createElement('code');value.className='output-field-value';
        const raw=typeof val==='string'?val:JSON.stringify(val,null,2);value.textContent=raw??'';
        const btn=document.createElement('button');btn.type='button';btn.className='copy-btn';btn.textContent='Copy';
        btn.addEventListener('click',()=>copyText(raw??'',btn));main.append(label,value);row.append(main,btn);target.append(row);
      }return;
    }
  }
  target.textContent=typeof data==='string'?data:JSON.stringify(data,null,2);
}
function setTheme(theme){
  document.documentElement.dataset.theme=theme;const dark=theme==='dark';
  $('themeIcon').textContent=dark?'☀':'☾';$('themeLabel').textContent=dark?'Light mode':'Dark mode';
  $('themeToggle').setAttribute('aria-label',`Switch to ${dark?'light':'dark'} mode`);
  try{localStorage.setItem('tayz-vault-theme',theme)}catch(e){}
}
let initialTheme='dark';try{initialTheme=localStorage.getItem('tayz-vault-theme')||'dark'}catch(e){}
setTheme(initialTheme);$('themeToggle').onclick=()=>setTheme(document.documentElement.dataset.theme==='dark'?'light':'dark');

function updateAnalytics(logList){
  const counts={info:0,warning:0,error:0};
  (logList||[]).forEach(item=>{
    const level=String(item.level||'info').toLowerCase();
    if(level.includes('warn'))counts.warning++;
    else if(level.includes('error')||level.includes('critical')||level.includes('fail'))counts.error++;
    else counts.info++;
  });
  $('infoCount').textContent=counts.info;$('warningCount').textContent=counts.warning;$('errorCount').textContent=counts.error;
  const max=Math.max(1,counts.info,counts.warning,counts.error);
  const chart=$('activityChart');chart.replaceChildren();
  [['Info',counts.info,''],['Warning',counts.warning,'warning'],['Error / Critical',counts.error,'error']].forEach(([label,count,cls])=>{
    const row=document.createElement('div');row.className='activity-row';
    const name=document.createElement('span');name.textContent=label;
    const track=document.createElement('div');track.className='activity-track';
    const fill=document.createElement('div');fill.className='activity-fill '+cls;fill.style.width=(count/max*100)+'%';track.append(fill);
    const number=document.createElement('strong');number.textContent=count;
    row.append(name,track,number);chart.append(row);
  });
}
async function refresh(){
  try{
    const s=await api('/api/status');$('serial').textContent=s.serial;$('revision').textContent='REV '+s.revision;$('uptime').textContent=s.uptime;
    $('total').textContent=s.counters.total;$('sessions').textContent=s.active_sessions;$('failed').textContent=s.failed_attempts;$('rotations').textContent=s.rotation_history_count;
    $('keys').replaceChildren();
    Object.entries(s.key_slots).forEach(([n,k])=>{
      const card=document.createElement('div');card.className='key';
      const title=document.createElement('b');title.textContent=`SLOT ${n} · ${k.type}`;
      const label=document.createElement('small');label.textContent=k.label;
      const state=document.createElement('small');state.textContent=`${k.locked?'🔒 Hardware locked':'Unlocked'} · Uses: ${k.uses}`;
      const expiry=document.createElement('small');expiry.textContent=`Expires: ${new Date(k.expires_at).toLocaleDateString()} · ${k.days_remaining} days left`;
      card.append(title,label,state,expiry);$('keys').append(card);
    });
    renderExpiryAlerts(s.expiring_keys||[]);
    await logs();
  }catch(e){console.error(e)}
}
async function logs(){
  try{
    const d=await api('/api/audit?limit=30');const list=d.logs||[];updateAnalytics(list);
    const body=$('logs');body.replaceChildren();
    list.slice().reverse().forEach(x=>{
      const tr=document.createElement('tr');
      [x.time,x.level,x.event,x.details].forEach(v=>{const td=document.createElement('td');td.textContent=v??'';tr.append(td)});
      body.append(tr);
    });
    if(!list.length){const tr=document.createElement('tr');const td=document.createElement('td');td.colSpan=4;td.textContent='No events';tr.append(td);body.append(tr)}
  }catch(e){$('logs').textContent=e.message}
}
$('encryptBtn').onclick=async()=>{try{const d=await api('/api/encrypt',post({plaintext:$('plaintext').value,slot:+$('encSlot').value}));show('encOut',d);if(d.success){$('ciphertext').value=d.ciphertext;$('nonce').value=d.nonce;$('mac').value=d.hmac;$('decSlot').value=d.slot}refresh()}catch(e){show('encOut',e.message)}};
$('decryptBtn').onclick=async()=>{try{show('decOut',await api('/api/decrypt',post({ciphertext:$('ciphertext').value,nonce:$('nonce').value,hmac:$('mac').value,slot:+$('decSlot').value})));refresh()}catch(e){show('decOut',e.message)}};
$('hashBtn').onclick=async()=>{try{show('hashOut',await api('/api/hash',post({data:$('hashData').value,algo:$('hashAlgo').value})))}catch(e){show('hashOut',e.message)}};
$('hmacBtn').onclick=async()=>{try{show('hmacOut',await api('/api/hmac',post({data:$('hmacData').value})))}catch(e){show('hmacOut',e.message)}};
$('signBtn').onclick=async()=>{try{const d=await api('/api/sign',post({data:$('signData').value}));show('signOut',d);if(d.signature)$('signature').value=d.signature;refresh()}catch(e){show('signOut',e.message)}};
$('verifyBtn').onclick=async()=>{try{show('signOut',await api('/api/verify',post({data:$('signData').value,signature:$('signature').value})));refresh()}catch(e){show('signOut',e.message)}};
$('deriveBtn').onclick=async()=>{try{show('deriveOut',await api('/api/derive-key',post({context:$('context').value})))}catch(e){show('deriveOut',e.message)}};
$('rotateBtn').onclick=async()=>{try{show('controlOut',await api('/api/rotate-key/'+$('controlSlot').value));refresh()}catch(e){show('controlOut',e.message)}};
$('readBtn').onclick=async()=>{try{show('controlOut',await api('/api/key-read/'+$('controlSlot').value));refresh()}catch(e){show('controlOut',e.message)}};
$('randomBtn').onclick=async()=>{try{show('controlOut',await api('/api/random?size=32'))}catch(e){show('controlOut',e.message)}};
$('tamperBtn').onclick=async()=>{try{show('controlOut',await api('/api/tamper?type=physical'));refresh()}catch(e){show('controlOut',e.message)}};
$('resetBtn').onclick=async()=>{try{show('controlOut',await api('/api/tamper-reset'));refresh()}catch(e){show('controlOut',e.message)}};
$('zeroBtn').onclick=async()=>{if(confirm('Zeroize all simulated keys? This cannot be undone until server restart.')){try{show('controlOut',await api('/api/zeroize',post({})));refresh()}catch(e){show('controlOut',e.message)}}};
$('benchBtn').onclick=async()=>{try{show('benchOut',await api(`/api/benchmark?size=${$('benchSize').value}&iterations=${$('benchIters').value}`));refresh()}catch(e){show('benchOut',e.message)}};
$('refreshLogs').onclick=logs;refresh();setInterval(refresh,5000);


// Whole-file encryption/decryption (AES-GCM) — downloads results directly to the browser.
function downloadBlob(blob, filename){
  const url=URL.createObjectURL(blob);const a=document.createElement('a');
  a.href=url;a.download=filename;document.body.appendChild(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1500);
}
async function fileOperation(url,inputId,slotId,buttonId,outputId,mode){
  const file=$(inputId).files[0];
  if(!file){show(outputId,'Please click Add File and choose a file first.');return;}
  const btn=$(buttonId);const old=btn.textContent;btn.disabled=true;btn.textContent=mode==='encrypt'?'Encrypting…':'Decrypting…';
  try{
    const form=new FormData();form.append('file',file);form.append('slot',$(slotId).value);
    const response=await fetch(url,{method:'POST',body:form});
    if(!response.ok){let message='File operation failed.';try{const d=await response.json();message=d.error||message}catch(e){}throw new Error(message)}
    const blob=await response.blob();
    let filename=mode==='encrypt'?file.name+'.tayz':file.name.replace(/\.tayz$/i,'');
    const disposition=response.headers.get('Content-Disposition')||'';
    const match=disposition.match(/filename\*=UTF-8''([^;]+)|filename="?([^";]+)"?/i);
    if(match)filename=decodeURIComponent(match[1]||match[2]);
    downloadBlob(blob,filename);
    show(outputId,{success:true,message:mode==='encrypt'?'File encrypted and downloaded successfully.':'File decrypted and downloaded successfully.',file:filename,size_bytes:blob.size,key_slot:Number($(slotId).value)});
    refresh();
  }catch(e){show(outputId,e.message)}
  finally{btn.disabled=false;btn.textContent=old}
}
$('chooseEncryptFile').onclick=()=>$('encryptFileInput').click();
$('chooseDecryptFile').onclick=()=>$('decryptFileInput').click();
$('encryptFileInput').addEventListener('change',()=>{$('encryptFileName').textContent=$('encryptFileInput').files[0]?.name||'No file selected'});
$('decryptFileInput').addEventListener('change',()=>{$('decryptFileName').textContent=$('decryptFileInput').files[0]?.name||'No file selected'});
$('encryptFileBtn').onclick=()=>fileOperation('/api/encrypt-file','encryptFileInput','encSlot','encryptFileBtn','encOut','encrypt');
$('decryptFileBtn').onclick=()=>fileOperation('/api/decrypt-file','decryptFileInput','decSlot','decryptFileBtn','decOut','decrypt');
