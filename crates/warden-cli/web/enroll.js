'use strict';
const token = location.hash.slice(1);
history.replaceState(null, '', '/');
const decode = str => Uint8Array.from(atob(str.replaceAll('-', '+').replaceAll('_', '/')), c=>c.charCodeAt(0));
const encode = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
async function post(path, body) {
  const res = await fetch(path,{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(body)});
  if (!res.ok) throw Error((await res.text()) || '注册已过期');
  return res.json();
}
document.querySelector('button').onclick = async e => {
  const button=e.currentTarget; button.disabled=true;
  try {
    const options=await post('/options',{});
    options.challenge=decode(options.challenge); options.user.id=decode(options.user.id);
    const c=await navigator.credentials.create({publicKey:options});
    await post('/finish',{rawId:encode(c.rawId),clientDataJSON:encode(c.response.clientDataJSON),attestationObject:encode(c.response.attestationObject)});
    document.querySelector('#status').textContent='凭证已注册，可关闭此页。';
    window.close();
  } catch(err){ document.querySelector('#status').textContent=err.message; button.disabled=false; }
};
