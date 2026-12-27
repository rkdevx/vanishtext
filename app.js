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
