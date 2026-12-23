export default {
 async fetch(request, env) {
  const url = new URL(request.url);
  if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(request);
  // Cloudflare Access must protect the entire deployed hostname.
  if (!env.BACKEND_URL || !env.BACKEND_API_KEY) return Response.json({error:'Backend not configured'}, {status:503});
  const path = url.pathname.slice(4);
  if (!(/^\/v1\/jobs(?:\/[a-f0-9-]{36})?$/.test(path) || path === '/health')) return new Response('Not found',{status:404});
  if (!['GET','POST'].includes(request.method) || (request.method==='POST' && path!='/v1/jobs')) return new Response('Method not allowed',{status:405});
  // Require a configured Access application and validate its JWT using the Access JWKS.
  try {
   const token=request.headers.get('Cf-Access-Jwt-Assertion');
   if (!token || !env.ACCESS_ISSUER || !env.ACCESS_AUD) throw Error();
   const [h,p,s]=token.split('.');
   const decode=x=>Uint8Array.from(atob(x.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(x.length/4)*4,'=')),c=>c.charCodeAt(0));
   const header=JSON.parse(new TextDecoder().decode(decode(h)));
   const claims=JSON.parse(new TextDecoder().decode(decode(p)));
   const now=Date.now()/1000;
   if(header.alg!=='RS256'||claims.iss!==env.ACCESS_ISSUER||!Array.isArray(claims.aud)||!claims.aud.includes(env.ACCESS_AUD)||!(claims.exp>now)||claims.nbf>now) throw Error();
   const keys=await fetch(env.ACCESS_ISSUER+'/cdn-cgi/access/certs').then(r=>r.json());
   const jwk=keys.keys.find(k=>k.kid===header.kid);
   const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
   if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode(s),new TextEncoder().encode(h+'.'+p))) throw Error();
  } catch {return Response.json({error:'Unauthorized'},{status:401});}
  if(request.method==='POST' && request.headers.get('Origin')!==url.origin) return new Response('Forbidden',{status:403});
  const headers={'X-API-Key':env.BACKEND_API_KEY,'Content-Type':'application/json'};
  const response=await fetch(env.BACKEND_URL.replace(/\/$/,'')+path,{method:request.method,headers,body:request.method==='POST'?await request.text():undefined,redirect:'manual'});
  return new Response(response.body,{status:response.status,headers:{'Content-Type':'application/json','Cache-Control':'no-store'}});
 }
}
