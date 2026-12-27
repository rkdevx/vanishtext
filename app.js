const API = location.hostname === 'localhost' ? 'http://localhost:8000' : '';
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const toB64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const fromB64 = (s) => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
const toHex = (bytes) => [...new Uint8Array(bytes)].map(b=>b.toString(16).padStart(2,'0')).join('');
async function derive(master, salt){
  const material = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  const aes = await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:enc.encode('VanishText message encryption v1')},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  const proof = await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:enc.encode('VanishText one-time claim v1')},material,{name:'HMAC',hash:'SHA-256',length:256},false,['sign']);
  return {aes,proof};
}
async function makeVerifier(proofKey,id){return toHex(await crypto.subtle.sign('HMAC',proofKey,enc.encode('claim:'+id)));}
async function create(){
  const message=$('message').value;
  if(!message.trim()){alert('Write a message first.');return;}
  $('createBtn').disabled=true;
  try{
    const id=toHex(crypto.getRandomValues(new Uint8Array(16)));
    const master=crypto.getRandomValues(new Uint8Array(32));
    const salt=crypto.getRandomValues(new Uint8Array(16));
    const iv=crypto.getRandomValues(new Uint8Array(12));
    const {aes,proof}=await derive(master,salt);
    const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv},aes,enc.encode(message));
    // The salt is stored alongside ciphertext; it is not secret.
    const verifier=await makeVerifier(proof,id);
    const payload={secret_id:id,ciphertext:toB64(cipher),iv:toB64(iv),verifier,expires_in:Number($('expiry').value)};
    const res=await fetch(`${API}/api/secrets`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(payload)});
    if(!res.ok)throw new Error((await res.json()).detail||'Could not create link.');
    // salt is included in fragment so the server never receives the key material.
    const url=`${location.origin}${location.pathname}#id=${id}&key=${toB64(master)}&salt=${toB64(salt)}`;
    $('shareUrl').value=url;$('created').classList.remove('hidden');
    
    $('message').value='';
  }catch(e){alert(e.message||'Something went wrong.');}
  finally{$('createBtn').disabled=false;}
}
async function revealSecret(){
  const params=new URLSearchParams(location.hash.slice(1));
  const id=params.get('id'),key=params.get('key'),salt=params.get('salt');
  if(!id&&!key&&!salt)return;
  const status=$('readStatus');status.textContent='Opening…';$('openBtn').disabled=true;
  try{
    if(!id||!key||!salt)throw new Error('This secret link is incomplete.');
    const master=fromB64(key),saltBytes=fromB64(salt);
    const res=await fetch(`${API}/api/secrets/${id}`);
    if(!res.ok)throw new Error((await res.json()).detail||'Secret unavailable.');
    const data=await res.json();
    const {aes,proof}=await derive(master,saltBytes);
    let plaintext;
    try{plaintext=await crypto.subtle.decrypt({name:'AES-GCM',iv:fromB64(data.iv)},aes,fromB64(data.ciphertext));}
    catch{throw new Error('Unable to decrypt. The link may be invalid or damaged.');}
    const verifier=await makeVerifier(proof,id);
    const claim=await fetch(`${API}/api/secrets/${id}/claim`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({verifier})});
    if(!claim.ok)throw new Error((await claim.json()).detail||'This secret was already viewed or expired.');
    $('secretText').textContent=new TextDecoder().decode(plaintext);
    $('secretText').classList.remove('hidden');status.textContent='This message has been claimed. It will not be available again.';
    // Remove key material from the visible address bar after successful claim.
    history.replaceState(null,'',location.pathname);
    afterClaim();
  }catch(e){status.textContent=e.message||'Secret unavailable.';}
}
function showOpenButton(){
  // Link previews / bots must not consume the secret: nothing is
  // fetched or claimed until a human clicks "Open Secret".
  const params=new URLSearchParams(location.hash.slice(1));
  if(!params.get('id')&&!params.get('key')&&!params.get('salt'))return;
  $('composePanel').classList.add('hidden');$('readPanel').classList.remove('hidden');
}
$('openBtn').addEventListener('click',revealSecret);
$('createBtn').addEventListener('click',create);
$('copyBtn').addEventListener('click',async()=>{await navigator.clipboard.writeText($('shareUrl').value);$('copyBtn').textContent='Copied!';});
showOpenButton();

const messageBox=$('message'),counter=$('count');
function updateCount(){counter.textContent=messageBox.value.length.toLocaleString('en-IN')+' / 10,000';}
messageBox.addEventListener('input',updateCount);
updateCount();

function afterClaim(){
const home='https://vanishtext.vercel.app/';
const btn=document.createElement('button');
btn.textContent='Create your own secret';
btn.onclick=()=>{location.href=home;};
$('secretText').after(btn);
const note=document.createElement('p');
note.className='hint';
let seconds=15;
note.textContent='Redirecting to VanishText home in '+seconds+' seconds…';
btn.after(note);
const timer=setInterval(()=>{seconds--;if(seconds<=0){clearInterval(timer);location.href=home;}else{note.textContent='Redirecting to VanishText home in '+seconds+' seconds…';}},1000);
}

const brandMark=document.querySelector('.brand-mark');
[brandMark,brandMark&&brandMark.nextElementSibling].forEach(el=>{if(!el)return;el.style.cursor='pointer';el.title='VanishText home';el.addEventListener('click',()=>{location.href='https://vanishtext.vercel.app/';});});

function showShare(url){
const old=$('shareOptions');if(old)old.remove();
const text='I sent you a one-time secret on VanishText. Open it once: '+url;
const box=document.createElement('div');box.id='shareOptions';
box.style.cssText='display:flex;flex-wrap:wrap;gap:8px;margin-top:12px';
const make=(label,fn)=>{const b=document.createElement('button');b.type='button';b.className='secondary';b.textContent=label;b.style.cssText='width:auto;flex:1 1 30%;padding:10px 8px';b.onclick=fn;box.appendChild(b);return b;};
const open=u=>window.open(u,'_blank','noopener');
make('WhatsApp',()=>open('https://wa.me/?text='+encodeURIComponent(text)));
make('X',()=>open('https://twitter.com/intent/tweet?text='+encodeURIComponent(text)));
make('Facebook',()=>open('https://www.facebook.com/sharer/sharer.php?u='+encodeURIComponent(url)+'&quote='+encodeURIComponent(text)));
make('Share…',async()=>{if(navigator.share){try{await navigator.share({title:'VanishText',text,url});}catch(e){}}else{await navigator.clipboard.writeText(text);alert('Share text copied.');}});
make('Instagram (copy link)',async e=>{await navigator.clipboard.writeText(url);e.target.textContent='Copied for Instagram';});
$('created').appendChild(box);
}
let sharedFor='';
setInterval(()=>{const u=$('shareUrl').value;if(u&&u!==sharedFor&&!$('created').classList.contains('hidden')){sharedFor=u;showShare(u);}},500);

const ICONS={
whatsapp:'<svg viewBox="0 0 24 24" width="24" height="24" fill="#25D366" aria-hidden="true"><path d="M17.472 14.382c-.297-.149-1.758-.867-2.03-.967-.273-.099-.471-.148-.67.15-.197.297-.767.966-.94 1.164-.173.199-.347.223-.644.075-.297-.15-1.255-.463-2.39-1.475-.883-.788-1.48-1.761-1.653-2.059-.173-.297-.018-.458.13-.606.134-.133.298-.347.446-.52.149-.174.198-.298.298-.497.099-.198.05-.371-.025-.52-.075-.149-.669-1.612-.916-2.207-.242-.579-.487-.5-.669-.51-.173-.008-.371-.01-.57-.01-.198 0-.52.074-.792.372-.272.297-1.04 1.016-1.04 2.479 0 1.462 1.065 2.875 1.213 3.074.149.198 2.096 3.2 5.077 4.487.709.306 1.262.489 1.694.625.712.227 1.36.195 1.871.118.571-.085 1.758-.719 2.006-1.413.248-.694.248-1.289.173-1.413-.074-.124-.272-.198-.57-.347m-5.421 7.403h-.004a9.87 9.87 0 01-5.031-1.378l-.361-.214-3.741.982.998-3.648-.235-.374a9.86 9.86 0 01-1.51-5.26c.001-5.45 4.436-9.884 9.888-9.884 2.64 0 5.122 1.03 6.988 2.898a9.825 9.825 0 012.893 6.994c-.003 5.45-4.437 9.884-9.885 9.884m8.413-18.297A11.815 11.815 0 0012.05 0C5.495 0 .16 5.335.157 11.892c0 2.096.547 4.142 1.588 5.945L.057 24l6.305-1.654a11.882 11.882 0 005.683 1.448h.005c6.554 0 11.89-5.335 11.893-11.893a11.821 11.821 0 00-3.48-8.413"/></svg>',
x:'<svg viewBox="0 0 24 24" width="22" height="22" fill="#fff" aria-hidden="true"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231 5.451-6.231zm-1.161 17.52h1.833L7.084 4.126H5.117l11.966 15.644z"/></svg>',
facebook:'<svg viewBox="0 0 24 24" width="24" height="24" fill="#1877F2" aria-hidden="true"><path d="M24 12.073c0-6.627-5.373-12-12-12s-12 5.373-12 12c0 5.99 4.388 10.954 10.125 11.854v-8.385H7.078v-3.47h3.047V9.43c0-3.007 1.792-4.669 4.533-4.669 1.312 0 2.686.235 2.686.235v2.953H15.83c-1.491 0-1.956.925-1.956 1.874v2.25h3.328l-.532 3.47h-2.796v8.385C19.612 23.027 24 18.062 24 12.073z"/></svg>',
instagram:'<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#E4405F" stroke-width="2" aria-hidden="true"><rect x="2.5" y="2.5" width="19" height="19" rx="5.5"/><circle cx="12" cy="12" r="4.2"/><circle cx="17.4" cy="6.6" r="1.15" fill="#E4405F" stroke="none"/></svg>',
share:'<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><path d="M8.6 10.7l6.8-4.2M8.6 13.3l6.8 4.2"/></svg>',
copy:'<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="2.5"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>'
};
function showShare(url){
const old=$('shareOptions');if(old)old.remove();
const text='I sent you a one-time secret on VanishText. Open it once: '+url;
const box=document.createElement('div');box.id='shareOptions';
box.style.cssText='display:flex;flex-wrap:wrap;gap:10px;margin-top:14px;justify-content:center';
const make=(icon,label,fn)=>{const b=document.createElement('button');b.type='button';b.className='secondary';b.innerHTML=ICONS[icon];b.title=label;b.setAttribute('aria-label',label);b.style.cssText='width:52px;height:52px;flex:0 0 52px;padding:0;display:flex;align-items:center;justify-content:center;border-radius:14px';b.onclick=fn;box.appendChild(b);return b;};
const open=u=>window.open(u,'_blank','noopener');
make('whatsapp','Share on WhatsApp',()=>open('https://wa.me/?text='+encodeURIComponent(text)));
make('x','Share on X',()=>open('https://twitter.com/intent/tweet?text='+encodeURIComponent(text)));
make('facebook','Share on Facebook',()=>open('https://www.facebook.com/sharer/sharer.php?u='+encodeURIComponent(url)+'&quote='+encodeURIComponent(text)));
make('instagram','Copy link for Instagram',async e=>{await navigator.clipboard.writeText(url);e.currentTarget.title='Copied for Instagram';e.currentTarget.setAttribute('aria-label','Copied for Instagram');});
make('share','Share…',async()=>{if(navigator.share){try{await navigator.share({title:'VanishText',text,url});}catch(err){}}else{await navigator.clipboard.writeText(text);alert('Share text copied.');}});
make('copy','Copy link',async e=>{await navigator.clipboard.writeText(url);e.currentTarget.title='Copied!';e.currentTarget.setAttribute('aria-label','Copied!');});
const copyBtn=$('copyBtn');copyBtn.innerHTML=ICONS.copy;copyBtn.title='Copy link';copyBtn.setAttribute('aria-label','Copy link');copyBtn.style.cssText='width:52px;height:52px;padding:0;display:inline-flex;align-items:center;justify-content:center;border-radius:14px;vertical-align:middle;margin-left:8px';
$('created').appendChild(box);
}
let claimedRedirect=false;
setInterval(()=>{const s=$('readStatus');if(!s||claimedRedirect)return;const t=s.textContent||'';if(/already|expired|unavailable|not found/i.test(t)&&!/incomplete|decrypt|invalid|damaged/i.test(t)){claimedRedirect=true;let seconds=5;const show=()=>{s.textContent='Already claimed. Redirecting to VanishText home in '+seconds+' seconds…';};show();const timer=setInterval(()=>{seconds--;if(seconds<=0){clearInterval(timer);location.href='https://vanishtext.vercel.app/';}else show();},1000);}},300);
