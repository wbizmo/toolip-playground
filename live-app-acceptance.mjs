import assert from 'node:assert/strict';
import { createHmac, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { GitHubAppApiClient } from '../toolip-source/dist/src/core/github/app-api.js';
import { GitHubAppWebhookService, createGitHubAppScorecardScanner } from '../toolip-source/dist/src/core/github/app-webhook.js';

const env = process.env;
const needed = ['TOOLIP_GITHUB_APP_ID','TOOLIP_GITHUB_APP_PRIVATE_KEY','TOOLIP_GITHUB_APP_WEBHOOK_SECRET','TOOLIP_GITHUB_APP_INSTALLATION_ID','GITHUB_REPOSITORY_ID','GH_TOKEN'];
const missing = needed.filter(key => !env[key]);
if (missing.length) throw Error('Owner configuration missing: ' + missing.join(', '));
assert.equal(env.GITHUB_REPOSITORY, 'wbizmo/toolip-playground');
const root = path.resolve('fixture');
const revision = execFileSync('git',['rev-parse','HEAD'],{cwd:root,encoding:'utf8'}).trim();
assert.equal(revision,'a1400f33ba29d422152a976978cf3526cd0eea3a');
assert.equal(execFileSync('git',['status','--porcelain'],{cwd:root,encoding:'utf8'}),'');
const repository = {name:env.GITHUB_REPOSITORY,root,installationId:Number(env.TOOLIP_GITHUB_APP_INSTALLATION_ID),repositoryId:Number(env.GITHUB_REPOSITORY_ID)};
assert(Number.isSafeInteger(repository.installationId) && repository.installationId > 0);
assert(Number.isSafeInteger(repository.repositoryId) && repository.repositoryId > 0);
const temporary = await mkdtemp(path.join(tmpdir(),'toolip-app-acceptance-'));
const audit = [];
const app = new GitHubAppApiClient({appId:env.TOOLIP_GITHUB_APP_ID,privateKey:env.TOOLIP_GITHUB_APP_PRIVATE_KEY});
const payload = {installation:{id:repository.installationId},repository:{id:repository.repositoryId,full_name:repository.name},after:revision,ref:'refs/heads/verify/toolip-app-clean-fixture-20261201',deleted:false};
const pushId = randomUUID();
let service, port;
async function start() {
  service = new GitHubAppWebhookService({
    webhookSecret:env.TOOLIP_GITHUB_APP_WEBHOOK_SECRET,
    repositories:[repository],stateFile:path.join(temporary,'deliveries.json'),
    scan:createGitHubAppScorecardScanner({offline:true}),
    publishResult:(work,repo,summary,signal)=>app.createSecurityCheck(work,repo,summary,signal),
    audit:entry=>audit.push(entry)
  });
  const listener=await service.listen(0,'127.0.0.1');
  port=listener.address().port;
}
async function deliver(event,id,data,valid=true) {
  const body=JSON.stringify(data);
  const signature='sha256='+(valid?createHmac('sha256',env.TOOLIP_GITHUB_APP_WEBHOOK_SECRET).update(body).digest('hex'):'0'.repeat(64));
  const response=await fetch('http://127.0.0.1:'+port+'/webhook',{method:'POST',headers:{'content-type':'application/json','x-github-event':event,'x-github-delivery':id,'x-hub-signature-256':signature},body,signal:AbortSignal.timeout(10000)});
  return {status:response.status,body:await response.json()};
}
async function waitFor(predicate,label) {
  const end=Date.now()+150000;
  while(Date.now()<end){const result=predicate();if(result)return result;await delay(250);}
  throw Error('Timed out: '+label);
}
async function checkResult(id) {
  const finished=await waitFor(()=>audit.find(e=>e.deliveryId===id && (e.event==='scan-finished'||e.event==='scan-failed')),'scan finished');
  assert.equal(finished.status,'complete',JSON.stringify(finished));
  assert.equal(finished.revision,revision);
  assert(audit.some(e=>e.deliveryId===id && e.event==='check-run-published'),'Real check publication failed');
  const endpoint='https://api.github.com/repos/'+repository.name+'/commits/'+revision+'/check-runs?filter=all&check_name=Toolip%20Security&per_page=100';
  let found;
  for(let i=0;i<10&&!found;i++){
    const response=await fetch(endpoint,{headers:{authorization:'Bearer '+env.GH_TOKEN,accept:'application/vnd.github+json','x-github-api-version':'2022-11-28'},redirect:'error',signal:AbortSignal.timeout(10000)});
    assert.equal(response.status,200,'Unable to read published checks');
    const data=await response.json();
    found=data.check_runs.find(c=>c.external_id===id && String(c.app?.id)===env.TOOLIP_GITHUB_APP_ID);
    if(!found)await delay(1000);
  }
  assert(found,'Check not found on immutable commit');
  assert.equal(found.head_sha,revision);
  assert.equal(found.status,'completed');
  assert.equal(found.conclusion,finished.findingCount===0?'success':'failure');
  return {id:found.id,externalId:id,headSha:revision,conclusion:found.conclusion,findingCount:finished.findingCount};
}
try {
  await start();
  assert.equal((await deliver('push',randomUUID(),payload,false)).status,401);
  assert.equal((await deliver('push',randomUUID(),{...payload,repository:{id:repository.repositoryId+1,full_name:repository.name}})).body.ignored,true);
  assert.equal((await deliver('push',pushId,payload)).status,202);
  assert.equal((await deliver('push',pushId,payload)).body.duplicate,true);
  const push=await checkResult(pushId);
  await service.close();service=undefined;
  await start();
  assert.equal((await deliver('push',pushId,payload)).body.duplicate,true);
  assert.equal((await deliver('installation',randomUUID(),{action:'suspend',installation:payload.installation})).status,202);
  assert.equal((await deliver('push',randomUUID(),payload)).body.ignored,true);
  assert.equal(service.scheduleAll(),0);
  assert.equal((await deliver('installation',randomUUID(),{action:'unsuspend',installation:payload.installation})).status,202);
  assert.equal(service.scheduleAll(),1);
  assert.equal(service.scheduleAll(),0);
  const queued=await waitFor(()=>audit.find(e=>e.event==='scan-finished' && e.deliveryId?.startsWith('scheduled-')),'scheduled scan');
  const scheduled=await checkResult(queued.deliveryId);
  assert.equal(execFileSync('git',['status','--porcelain'],{cwd:root,encoding:'utf8'}),'');
  const report={fixture:revision,deliveryTransport:'locally signed synthetic HTTP events; not GitHub-origin delivery',actualGitHubChecks:[push,scheduled],invalidHmacRejected:true,wrongRepositoryIgnored:true,replayRejectedAcrossRestart:true,suspensionAndScheduleVerified:true};
  console.log(JSON.stringify(report));
  await writeFile(path.join(env.RUNNER_TEMP,'toolip-app-acceptance.json'),JSON.stringify(report,null,2));
} finally {
  if(service)await service.close();
  await rm(temporary,{recursive:true,force:true});
}
