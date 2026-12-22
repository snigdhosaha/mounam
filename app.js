'use strict';
/* Mounam — zero-server P2P. No storage APIs. Manual token signaling only,
   so it runs on GitHub Pages / Cloudflare Pages / any static host. */
const $=id=>document.getElementById(id);
const enc=new TextEncoder(),dec=new TextDecoder();
const ICE=[{urls:'stun:stun.l.google.com:19302'},{urls:'stun:stun1.l.google.com:19302'},
 {urls:'stun:stun.cloudflare.com:3478'},
 {urls:['turn:openrelay.metered.ca:80','turn:openrelay.metered.ca:443'],username:'openrelayproject',credential:'openrelayproject'}];
let state='IDLE',pc=null,dc=null,role=null,localDesc=null,remoteDesc=null;
let myKeys=null,myPubRaw=null,peerPubRaw=null,txChain=null,rxChain=null,epoch=0,txSeq=0,rxSeen=new Set();
let commitNonce=null,peerCommit=null,verified=false,chaffTimer=null,localStream=null,polite=false,makingOffer=false;
const pending=new Map(),incoming=new Map(),trackedBuffers=[],objectUrls=[];
const SYL=['om','agni','vayu','surya','soma','prana','dharma','satya','jyoti','shanti','akasha','tejas','indra','varuna','mitra','rudra'];

function setState(s){state=s;$('statePill').textContent='['+s+']';}
function log(m,cls){const d=document.createElement('div');if(cls)d.className=cls;
 d.textContent=new Date().toLocaleTimeString()+' '+m;$('log').append(d);$('log').scrollTop=1e9;}
const b64u=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unb64u=s=>{s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4)s+='=';
 return Uint8Array.from(atob(s),c=>c.charCodeAt(0));};
async function sha384(b){return new Uint8Array(await crypto.subtle.digest('SHA-384',b));}
async function sha256(b){return new Uint8Array(await crypto.subtle.digest('SHA-256',b));}
function concat(...arrs){let n=arrs.reduce((a,x)=>a+x.length,0),o=new Uint8Array(n),p=0;
 for(const a of arrs){o.set(a,p);p+=a.length;}return o;}

/* ---------- Token codec: JSON -> deflate-raw (if available) -> CRC32C -> base64url ---------- */
const CRC_TABLE=(()=>{const t=new Uint32Array(256);for(let i=0;i<256;i++){let c=i;
 for(let k=0;k<8;k++)c=c&1?0x82F63B78^(c>>>1):c>>>1;t[i]=c>>>0;}return t;})();
function crc32c(b){let c=0xFFFFFFFF;for(const x of b)c=CRC_TABLE[(c^x)&0xFF]^(c>>>8);return (c^0xFFFFFFFF)>>>0;}
async function deflate(b){if(!window.CompressionStream)return null;
 const s=new Blob([b]).stream().pipeThrough(new CompressionStream('deflate-raw'));
 return new Uint8Array(await new Response(s).arrayBuffer());}
async function inflate(b){const s=new Blob([b]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
 const out=new Uint8Array(await new Response(s).arrayBuffer());
 if(out.length>262144)throw new Error('token too large (zip-bomb guard)');return out;}
async function encodeToken(obj){
 const raw=enc.encode(JSON.stringify(obj));let body=await deflate(raw),flag=1;
 if(!body||body.length>=raw.length){body=raw;flag=0;}
 const head=new Uint8Array([flag]);const crc=new Uint8Array(4);
 new DataView(crc.buffer).setUint32(0,crc32c(concat(head,body)));
 return 'MOUNAM1.'+b64u(concat(head,body,crc));}
async function decodeToken(str){
 const clean=str.replace(/\s+/g,'').replace(/^MOUNAM1\./,'');
 if(clean.length>200000)throw new Error('token too large');
 const all=unb64u(clean);if(all.length<6)throw new Error('token too short or corrupted');
 const body=all.slice(0,-4),crc=new DataView(all.buffer,all.byteOffset+all.length-4).getUint32(0);
 if(crc32c(body)!==crc)throw new Error('CRC mismatch — the token was corrupted while copying, copy the whole token again');
 const raw=body[0]===1?await inflate(body.slice(1)):body.slice(1);
 const obj=JSON.parse(dec.decode(raw));
 if(!obj||!obj.sdp||!obj.sdp.includes('m=application'))throw new Error('token contains no valid SDP');
 return obj;}

/* ---------- WebRTC ---------- */
function newPC(){
 pc=new RTCPeerConnection({iceServers:ICE,iceCandidatePoolSize:4});
 pc.oniceconnectionstatechange=()=>{log('ICE: '+pc.iceConnectionState);
   if(pc.iceConnectionState==='failed')log('ICE failed — both peers may be behind strict NAT. One of you should switch to mobile data or another Wi-Fi and retry.','err');};
 pc.onconnectionstatechange=()=>log('Connection: '+pc.connectionState);
 pc.ondatachannel=e=>{dc=e.channel;wireChannel();};
 pc.ontrack=e=>{$('videos').hidden=false;$('remoteVideo').srcObject=e.streams[0];
   $('remoteVideo').play().catch(()=>log('Tap the video to enable sound','err'));};
 pc.onnegotiationneeded=async()=>{try{makingOffer=true;
   await pc.setLocalDescription();sendControl({k:'reneg',sdp:pc.localDescription.sdp,type:pc.localDescription.type});
  }catch(e){log('renegotiation: '+e.message,'err');}finally{makingOffer=false;}};
 return pc;}
function waitIce(){return new Promise(res=>{if(pc.iceGatheringState==='complete')return res();
 const t=setTimeout(()=>{log('ICE gathering timeout — building token with the candidates gathered so far');res();},7000);
 pc.addEventListener('icegatheringstatechange',function h(){
  if(pc.iceGatheringState==='complete'){clearTimeout(t);pc.removeEventListener('icegatheringstatechange',h);res();}});});}
async function makeToken(kind){
 await waitIce();localDesc=pc.localDescription.sdp;
 const cands=(localDesc.match(/a=candidate:[^\r\n]*/g)||[]);
 const srflx=cands.filter(c=>c.includes(' srflx ')).length,relay=cands.filter(c=>c.includes(' relay ')).length;
 const tok=await encodeToken({v:1,kind,sdp:localDesc});
 $('myToken').value=tok;
 log(kind+' token created: '+tok.length+' chars, candidates '+cands.length+' (srflx '+srflx+', relay '+relay+')','ok');
 if(!srflx&&!relay)log('Warning: only local candidates — peers on another network may not connect','err');
 return tok;}

$('initBtn').onclick=async()=>{try{role='initiator';polite=false;setState('GATHERING');
 newPC();dc=pc.createDataChannel('mounam',{ordered:true});wireChannel();
 await pc.setLocalDescription(await pc.createOffer());await makeToken('offer');setState('HANDSHAKE');
 log('Send the Offer token to your peer. When they return an Answer, paste it below and press [03] CONNECT.');
 }catch(e){log('INITIATE failed: '+e.message,'err');}};
$('joinBtn').onclick=async()=>{try{const t=await decodeToken($('peerToken').value);
 if(t.kind!=='offer')throw new Error('This is not an Offer token. Paste an Offer and press JOIN, or paste an Answer and press CONNECT.');
 role='joiner';polite=true;setState('GATHERING');newPC();remoteDesc=t.sdp;
 await pc.setRemoteDescription({type:'offer',sdp:t.sdp});
 await pc.setLocalDescription(await pc.createAnswer());await makeToken('answer');setState('HANDSHAKE');
 log('Send the Answer token back to your peer. You will connect as soon as they press CONNECT.');
 }catch(e){log('JOIN failed: '+e.message,'err');}};
$('connectBtn').onclick=async()=>{try{if(!pc)throw new Error('Press [01] INITIATE first');
 const t=await decodeToken($('peerToken').value);
 if(t.kind!=='answer')throw new Error('This is not an Answer token');
 if(pc.signalingState==='stable'&&pc.remoteDescription)throw new Error('Already connected or connecting');
 remoteDesc=t.sdp;await pc.setRemoteDescription({type:'answer',sdp:t.sdp});
 log('Answer accepted — connecting…');}catch(e){log('CONNECT failed: '+e.message,'err');}};
$('copyBtn').onclick=async()=>{const v=$('myToken').value;if(!v)return log('Create a token first','err');
 try{await navigator.clipboard.writeText(v);log('Token copied ✓','ok');}
 catch{$('myToken').select();document.execCommand('copy');log('Token selected — copy it now');}};

/* ---------- Channel + crypto handshake ---------- */
function wireChannel(){dc.binaryType='arraybuffer';
 dc.onopen=async()=>{log('DataChannel open ✓','ok');$('peerState').textContent='— connected ✓';
  sendControl({k:'ping',t:Date.now()});await startCrypto();};
 dc.onclose=()=>{log('Channel closed','err');$('peerState').textContent='— disconnected';};
 dc.onerror=e=>log('Channel error: '+(e.message||e),'err');
 dc.onmessage=onMessage;}
function sendControl(o){if(dc&&dc.readyState==='open')dc.send('MNM1:'+JSON.stringify(o));}
async function startCrypto(){
 myKeys=await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-384'},true,['deriveBits']);
 myPubRaw=new Uint8Array(await crypto.subtle.exportKey('raw',myKeys.publicKey));
 commitNonce=crypto.getRandomValues(new Uint8Array(32));
 const commit=await sha256(concat(myPubRaw,commitNonce));
 sendControl({k:'commit',c:b64u(commit)});log('SAS commitment sent');}
async function deriveKeys(){
 const peerPub=await crypto.subtle.importKey('raw',peerPubRaw,{name:'ECDH',namedCurve:'P-384'},false,[]);
 const secret=new Uint8Array(await crypto.subtle.deriveBits({name:'ECDH',public:peerPub},myKeys.privateKey,384));
 const [a,b]=role==='initiator'?[localDesc,remoteDesc]:[remoteDesc,localDesc];
 const transcript=await sha384(enc.encode(a+'\n'+b));
 const pubs=[myPubRaw,peerPubRaw].sort((x,y)=>b64u(x)<b64u(y)?-1:1);
 const ikm=concat(secret,transcript,pubs[0],pubs[1]);
 const base=await crypto.subtle.importKey('raw',ikm,'HKDF',false,['deriveBits']);
 const derive=async(info,len)=>new Uint8Array(await crypto.subtle.deriveBits(
   {name:'HKDF',hash:'SHA-384',salt:transcript,info:enc.encode(info)},base,len*8));
 const root=await derive('mounam-root-v1',32);
 const txInfo=role==='initiator'?'mounam-tx-i':'mounam-tx-j';
 const rxInfo=role==='initiator'?'mounam-rx-i':'mounam-rx-j';
 /* initiator tx == joiner rx by construction below */
 txChain=await derive(role==='initiator'?'chain-i2j':'chain-j2i',32);
 rxChain=await derive(role==='initiator'?'chain-j2i':'chain-i2j',32);
 secret.fill(0);
 const digest=await sha384(concat(root,transcript));
 showSAS(digest);log('E2EE keys ready ✓ (P-384 + HKDF-SHA-384 + AES-256-GCM)','ok');
 flushQueue();}
function showSAS(digest){
 let digits='';for(let i=0;i<60;i++)digits+=digest[i%digest.length]%10;
 $('sasDigits').textContent=digits.replace(/(\d{5})(?=\d)/g,'$1 ');
 $('sasMantra').textContent=Array.from(digest.slice(0,12),b=>SYL[b%16]).join(' · ');
 $('sasBox').hidden=false;}
$('verifyBtn').onclick=()=>{verified=true;setState('VERIFIED');
 log('SAS verified ✓','ok');$('sasBox').hidden=true;};

/* ---------- Ratchet + AES-GCM frames ----------
   Frame: [1B ver][1B type][4B epoch][4B transfer][4B idx][4B total][12B IV][ct+tag]
   Plaintext inside: [2B innerLen][payload][PADME padding] */
const BUCKETS=[256,1024,4096,16384];
async function nextKey(chain,seq){
 const base=await crypto.subtle.importKey('raw',chain,'HKDF',false,['deriveBits','deriveKey']);
 const info=enc.encode('msg-'+seq);
 const key=await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-384',salt:new Uint8Array(0),info},
   base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
 const next=new Uint8Array(await crypto.subtle.deriveBits(
   {name:'HKDF',hash:'SHA-384',salt:new Uint8Array(0),info:enc.encode('chain-'+seq)},base,256));
 return{key,next};}
async function encryptFrame(type,transfer,idx,total,payload){
 const seq=txSeq++;const{key,next}=await nextKey(txChain,seq);txChain=next;
 if(seq>0&&seq%50===0)epoch++;
 const inner=new Uint8Array(2+payload.length);
 new DataView(inner.buffer).setUint16(0,payload.length);inner.set(payload,2);
 const bucket=BUCKETS.find(b=>b>=inner.length)||Math.ceil(inner.length/16384)*16384;
 const padded=new Uint8Array(bucket);padded.set(inner);
 crypto.getRandomValues(padded.subarray(inner.length));
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const aad=new Uint8Array(18);const dv=new DataView(aad.buffer);
 aad[0]=1;aad[1]=type;dv.setUint32(2,epoch);dv.setBigUint64(10,BigInt(seq));
 const ct=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},key,padded));
 const frame=new Uint8Array(34+ct.length);const fd=new DataView(frame.buffer);
 frame[0]=1;frame[1]=type;fd.setUint32(2,epoch);fd.setUint32(6,transfer);
 fd.setUint32(10,idx);fd.setUint32(14,total);fd.setUint32(18,seq);frame.set(iv,22);frame.set(ct,34);
 return frame;}
async function decryptFrame(frame){
 if(frame.length<46)throw new Error('frame too short');
 const fd=new DataView(frame.buffer,frame.byteOffset,frame.byteLength);
 const type=frame[1],ep=fd.getUint32(2),transfer=fd.getUint32(6),idx=fd.getUint32(10),
       total=fd.getUint32(14),seq=fd.getUint32(18);
 const ivBytes=frame.slice(22,34),ct=frame.slice(34);
 if(rxSeen.has(seq))throw new Error('replay/duplicate seq '+seq);
 /* chain must advance in order; ordered channel guarantees this */
 const{key,next}=await nextKey(rxChain,seq);rxChain=next;rxSeen.add(seq);
 const aad=new Uint8Array(18);const dv=new DataView(aad.buffer);
 aad[0]=1;aad[1]=type;dv.setUint32(2,ep);dv.setBigUint64(10,BigInt(seq));
 const padded=new Uint8Array(await crypto.subtle.decrypt(
   {name:'AES-GCM',iv:ivBytes,additionalData:aad},key,ct));
 const len=new DataView(padded.buffer,padded.byteOffset).getUint16(0);
 if(len>padded.length-2)throw new Error('invalid inner length');
 return{type,transfer,idx,total,payload:padded.slice(2,2+len)};}
async function sendEncrypted(type,transfer,idx,total,payload){
 dc.send((await encryptFrame(type,transfer,idx,total,payload)).buffer);}

/* ---------- Messages ---------- */
const queue=[];
function addMsg(text,who,status){const d=document.createElement('div');d.className='msg '+who;
 const s=document.createElement('span');s.textContent=text;d.append(s);
 const sm=document.createElement('small');sm.textContent=status||'';d.append(sm);
 $('messages').append(d);$('messages').scrollTop=1e9;return sm;}
async function flushQueue(){while(queue.length&&txChain){const q=queue.shift();await q();}}
async function sendChat(){
 const text=$('msgInput').value.trim();if(!text)return;$('msgInput').value='';
 const sm=addMsg(text,'me','pending…');
 const job=async()=>{try{const id=crypto.getRandomValues(new Uint32Array(1))[0];
   pending.set(id,sm);await sendEncrypted(1,id,0,1,enc.encode(text));sm.textContent='sent ✓';
  }catch(e){sm.textContent='failed: '+e.message;}};
 if(!dc||dc.readyState!=='open'){sm.textContent='Not connected — finish the handshake first';queue.push(job);return;}
 if(!txChain){sm.textContent='setting up crypto…';queue.push(job);return;}
 job();}
$('sendBtn').onclick=sendChat;
$('msgInput').addEventListener('keydown',e=>{if(e.key==='Enter')sendChat();});

async function onMessage(ev){
 if(typeof ev.data==='string'&&ev.data.startsWith('MNM1:')){
  const o=JSON.parse(ev.data.slice(5));
  if(o.k==='ping'){sendControl({k:'pong',t:o.t});log('Peer ping received, pong sent ✓','ok');}
  else if(o.k==='pong')log('Peer reachable ✓ RTT '+(Date.now()-o.t)+'ms','ok');
  else if(o.k==='commit'){peerCommit=o.c;
    if(myPubRaw)sendControl({k:'reveal',pub:b64u(myPubRaw),nonce:b64u(commitNonce)});}
  else if(o.k==='reveal'){const pub=unb64u(o.pub),nonce=unb64u(o.nonce);
    const c=b64u(await sha256(concat(pub,nonce)));
    if(peerCommit&&c!==peerCommit){log('SAS commitment mismatch — possible MITM!','err');return;}
    if(!peerPubRaw){peerPubRaw=pub;await deriveKeys();}}
  else if(o.k==='reneg'){const collision=o.type==='offer'&&(makingOffer||pc.signalingState!=='stable');
    if(!polite&&collision){log('negotiation collision — impolite peer, ignoring');return;}
    await pc.setRemoteDescription({type:o.type,sdp:o.sdp});
    if(o.type==='offer'){await pc.setLocalDescription();
      sendControl({k:'reneg',sdp:pc.localDescription.sdp,type:'answer'});}}
  return;}
 const buf=ev.data instanceof Blob?new Uint8Array(await ev.data.arrayBuffer()):new Uint8Array(ev.data);
 try{const f=await decryptFrame(buf);
  if(f.type===4)return; /* chaff */
  if(f.type===3){const sm=pending.get(f.transfer);if(sm)sm.textContent='delivered ✓✓';return;}
  if(f.type===1){addMsg(dec.decode(f.payload),'peer',verified?'verified ✓':'unverified');
    await sendEncrypted(3,f.transfer,0,1,new Uint8Array(0));return;}
  if(f.type===2)await receiveChunk(f);
 }catch(e){log('frame decrypt failed: '+e.message,'err');}}

/* ---------- File transfer ---------- */
const CHUNK=12000;
$('fileInput').onchange=async e=>{const file=e.target.files[0];if(!file)return;
 if(!txChain)return log('Connect first','err');
 const data=new Uint8Array(await file.arrayBuffer());trackedBuffers.push(data);
 const viewOnce=$('viewOnce').checked&&file.type.startsWith('image/');
 const meta=enc.encode(JSON.stringify({name:file.name,type:file.type,size:file.size,viewOnce}));
 const total=Math.ceil(data.length/CHUNK)+1;
 const tid=crypto.getRandomValues(new Uint32Array(1))[0];
 dc.bufferedAmountLowThreshold=262144;
 const send=async(idx,payload)=>{while(dc.bufferedAmount>1048576)
   await new Promise(r=>dc.addEventListener('bufferedamountlow',r,{once:true}));
  await sendEncrypted(2,tid,idx,total,payload);
  $('progressWrap').hidden=false;
  $('progressBar').style.width=Math.round((idx+1)/total*100)+'%';
  $('progressText').textContent=file.name+' '+Math.round((idx+1)/total*100)+'%';};
 await send(0,meta);
 for(let i=0;i<total-1;i++)await send(i+1,data.slice(i*CHUNK,(i+1)*CHUNK));
 log('File sent: '+file.name,'ok');e.target.value='';};
async function receiveChunk(f){
 let t=incoming.get(f.transfer);
 if(!t){t={parts:new Array(f.total),got:0,meta:null};incoming.set(f.transfer,t);}
 if(f.idx===0)t.meta=JSON.parse(dec.decode(f.payload));else t.parts[f.idx]=f.payload;
 t.got++;
 $('progressWrap').hidden=false;
 $('progressBar').style.width=Math.round(t.got/f.total*100)+'%';
 $('progressText').textContent='Receiving… '+Math.round(t.got/f.total*100)+'%';
 if(t.got<f.total)return;
 incoming.delete(f.transfer);
 const body=concat(...t.parts.slice(1));trackedBuffers.push(body);
 if(t.meta.viewOnce)return showViewOnce(body,t.meta);
 const url=URL.createObjectURL(new Blob([body],{type:t.meta.type}));objectUrls.push(url);
 const d=document.createElement('div');d.className='msg peer';
 const a=document.createElement('a');a.href=url;a.download=t.meta.name;
 a.textContent='⬇ '+t.meta.name+' ('+Math.round(t.meta.size/1024)+' KB)';a.style.color='var(--green)';
 d.append(a);$('messages').append(d);log('File received: '+t.meta.name,'ok');}
async function showViewOnce(bytes,meta){
 const bmp=await createImageBitmap(new Blob([bytes],{type:meta.type}));
 const d=document.createElement('div');d.className='msg peer';
 const c=document.createElement('canvas');c.width=bmp.width;c.height=bmp.height;
 const sm=document.createElement('small');sm.textContent='View-once image — tap to view for 10 seconds';
 d.append(c,sm);$('messages').append(d);
 c.onclick=()=>{c.getContext('2d').drawImage(bmp,0,0);c.classList.add('revealed');
  let n=10;sm.textContent=n+'s';
  const iv=setInterval(()=>{sm.textContent=(--n)+'s';
   if(n<=0){clearInterval(iv);c.getContext('2d').clearRect(0,0,c.width,c.height);
    bmp.close();bytes.fill(0);c.remove();sm.textContent='Image destroyed 🔥';}},1000);};}
$('chaff').onchange=e=>{clearInterval(chaffTimer);
 if(e.target.checked)chaffTimer=setInterval(async()=>{
  if(txChain&&dc&&dc.readyState==='open')
   await sendEncrypted(4,0,0,1,crypto.getRandomValues(new Uint8Array(64)));
 },3000+Math.random()*2000);};

/* ---------- Media ---------- */
async function startMedia(constraints,label){
 try{if(!pc)return log('Connect first','err');
  localStream=await navigator.mediaDevices[constraints==='screen'?'getDisplayMedia':'getUserMedia'](
   constraints==='screen'?{video:true,audio:true}:constraints);
  $('videos').hidden=false;$('localVideo').srcObject=localStream;
  for(const tr of localStream.getTracks())pc.addTrack(tr,localStream);
  $('muteBtn').hidden=false;$('endCallBtn').hidden=false;log(label+' on ✓','ok');
 }catch(e){log(label+' failed: '+e.name+' — allow camera/mic permission in your browser','err');}}
$('voiceBtn').onclick=()=>startMedia({audio:{echoCancellation:true,noiseSuppression:true}},'Voice');
$('videoBtn').onclick=()=>startMedia({audio:true,video:true},'Video');
$('screenBtn').onclick=()=>startMedia('screen','Screen share');
$('muteBtn').onclick=()=>{if(!localStream)return;
 const t=localStream.getAudioTracks()[0];if(t){t.enabled=!t.enabled;
 $('muteBtn').textContent=t.enabled?'Mute':'Unmute';}};
$('endCallBtn').onclick=()=>{if(localStream)localStream.getTracks().forEach(t=>t.stop());
 localStream=null;$('videos').hidden=true;$('muteBtn').hidden=true;$('endCallBtn').hidden=true;};

/* ---------- Telemetry ---------- */
setInterval(async()=>{if(!pc)return;try{const stats=await pc.getStats();let rtt='—',pair='—';
 stats.forEach(s=>{if(s.type==='candidate-pair'&&s.state==='succeeded'){
   rtt=Math.round((s.currentRoundTripTime||0)*1000)+'ms';
   const local=stats.get(s.localCandidateId);if(local)pair=local.candidateType;}});
 $('telemetry').textContent='RTT '+rtt+' · pair '+pair+' · epoch '+epoch+' · seq '+txSeq;
 }catch{}},2000);

/* ---------- Burn ---------- */
let lastEsc=0;
function burn(){setState('BURNED');clearInterval(chaffTimer);
 for(const b of trackedBuffers){crypto.getRandomValues(b);b.fill(0);}
 if(txChain)txChain.fill(0);if(rxChain)rxChain.fill(0);
 objectUrls.forEach(u=>URL.revokeObjectURL(u));
 if(localStream)localStream.getTracks().forEach(t=>t.stop());
 if(dc)dc.close();if(pc)pc.close();
 $('messages').replaceChildren();$('myToken').value='';$('peerToken').value='';
 $('sasBox').hidden=true;$('videos').hidden=true;$('peerState').textContent='— burned';
 log('🔥 Agni-Visarjan complete. Reload the page to start over.','err');}
$('burnBtn').onclick=burn;
addEventListener('keydown',e=>{if(e.key==='Escape'){const n=Date.now();
 if(n-lastEsc<500)burn();lastEsc=n;}});

/* ---------- Boot ---------- */
(async()=>{setState('BOOT');
 if(!crypto.subtle||!window.RTCPeerConnection){log('This browser lacks WebRTC/crypto support','err');return;}
 await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-384'},false,['deriveBits']);
 setState('IDLE');log('Mounam ready. Press [01] INITIATE, or take a peer Offer and press [02] JOIN.','ok');})();
