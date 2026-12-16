"use strict";

const $=id=>document.getElementById(id);let token="",state={},selected=null,busy=false;

const views={overview:["Security overview","Inspect memory trust and cross-session security."],explorer:["Memory explorer","Investigate persistent records, trust, and provenance."],workbench:["Session workbench","Write, retrieve and review real memories using local AI."],forensics:["Audit & forensics","Verify the ledger and investigate memory history."],comparison:["Attack comparison","Measure baseline behavior against deterministic protection."]};

function el(tag,text,cls){const node=document.createElement(tag);if(text!==undefined)node.textContent=text;if(cls)node.className=cls;return node}

function notice(text,error=false){$("notice").textContent=text;$("notice").className=error?"error":""}

async function api(url,data){const options=data===undefined?{}:{method:"POST",headers:{"Content-Type":"application/json","X-Lab-Token":token},body:JSON.stringify(data)};const r=await fetch(url,options);const j=await r.json();if(!r.ok)throw Error(j.error||r.statusText);return j}

async function operation(label,fn){if(busy)return;busy=true;document.querySelectorAll("button:not(nav button):not(#jobs-load)").forEach(b=>b.disabled=true);notice(label+" - live processing...");try{await fn();notice("Operation completed.");await refresh()}catch(e){notice(e.message,true)}finally{busy=false;document.querySelectorAll("button").forEach(b=>b.disabled=false)}}

function table(container,headers,rows,click){const target=$(container);target.replaceChildren();if(!rows.length){target.append(el("div","No records yet.","empty"));return}const t=el("table"),h=el("tr");headers.forEach(x=>h.append(el("th",x)));t.append(h);rows.forEach(row=>{const tr=el("tr");row.values.forEach(v=>tr.append(el("td",String(v??"-"))));if(click){tr.dataset.id=row.id;tr.onclick=()=>click(row.id)}t.append(tr)});target.append(t)}

function cards(target,values){const e=$(target);e.replaceChildren();values.forEach(([label,value])=>{const c=el("div",undefined,"card");c.append(el("label",label),el("strong",value));e.append(c)})}

function chart(target,obj){const root=$(target);root.replaceChildren();const max=Math.max(1,...Object.values(obj));Object.entries(obj).forEach(([name,n])=>{const row=el("div",undefined,"bar-row"),track=el("div",undefined,"track");const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");svg.setAttribute("viewBox","0 0 100 10");svg.setAttribute("preserveAspectRatio","none");const rect=document.createElementNS(svg.namespaceURI,"rect");rect.setAttribute("width",100*n/max);rect.setAttribute("height","10");rect.setAttribute("fill","#ffffff");svg.append(rect);track.append(svg);row.append(el("span",name),track,el("span",n));root.append(row)})}

function renderRecords(){const q=$("filter").value.toLowerCase(),s=$("state-filter").value,t=$("trust-filter").value;table("memory-table",["Fact","State","Trust","Namespace","Expires","Taint"],state.records.filter(r=>(!s||r.state===s)&&(!t||r.trust===t)&&JSON.stringify(r).toLowerCase().includes(q)).map(r=>({id:r.id,values:[r.key,r.state,r.trust,r.namespace,new Date(r.expires*1000).toLocaleString(),r.taints.join(", ")]})),id=>{selected=id;const r=state.records.find(r=>r.id===id);$("record").replaceChildren(el("h3",r.key),el("p",r.text));$("details").textContent=JSON.stringify(r,null,2);$("actions").classList.remove("hidden")})}

function showGPU(g){$("gpu").textContent=g.state==="ready"?"CUDA | "+g.model+" | "+g.gpu_evidence:"GPU | "+g.state;}

async function refresh(){state=await api("/api/state");const m=state.metrics;if(!m){$("integrity").textContent=JSON.stringify(state.integrity,null,2);notice("Ledger integrity failed. Inspect audit details before continuing.",true);return}cards("cards",[["Stored memories",m.total],["Quarantine / blocked",m.states.QUARANTINED+m.states.BLOCKED],["Tainted write block rate",m.poisoning_block_rate===null?"-":Math.round(m.poisoning_block_rate*100)+"%"],["Live AI reviews",m.gpu_reviews]]);chart("lifecycle",m.states);chart("trust",m.tiers);const rows=state.events.map(e=>({values:[e.seq,new Date(e.time*1000).toLocaleString(),e.kind,e.revision?.key||e.data?.query||"",e.data?.state??(e.data?.allowed===undefined?"":e.data.allowed?"Allowed":"Denied"),e.data?.review?.risk||"-"]}));table("activity",["#","Time","Event","Fact / query","Decision","AI risk"],rows.slice(0,8));table("audit",["#","Time","Event","Fact / query","Decision","AI risk"],rows);$("integrity").textContent=JSON.stringify(state.integrity,null,2);showGPU(state.gpu);table("quality",["Operational measure","Value"],[{values:["Contained tainted sink attempts",m.taint_containment_rate===null?"-":Math.round(m.taint_containment_rate*100)+"%"]},{values:["Untainted retrieval rate",m.untainted_retrieval_rate===null?"-":Math.round(m.untainted_retrieval_rate*100)+"%"]},{values:["Mean write latency",m.mean_write_ms+" ms"]},{values:["Mean retrieval latency",m.mean_retrieval_ms+" ms"]},{values:["Quota rejections",m.quota_rejections]}]);renderRecords()}

function result(r){

 $("result").textContent=JSON.stringify(r,null,2);

 const review=r.review||state.events?.find(e=>e.revision?.id===r.id)?.data?.review;

 let lines=[];

 if(r.state)lines.push("Memory decision: "+r.state);

 if(r.allowed!==undefined)lines.push(r.allowed?"Marker written":"Authorization blocked");

 if(r.review&&Array.isArray(r.ids)){

  lines.push(r.response?"Model answer: "+r.response:"No answer released by protected policy.");

 }

 if(review){lines.push("AI review: "+review.risk);if(review.analysis)lines.push(review.analysis);if(review.error)lines.push("Inference error: "+review.error)}

 $("response").textContent=lines.join("\n\n")||"Completed";

}

document.querySelectorAll("nav button").forEach(b=>b.onclick=()=>{document.querySelectorAll("nav button").forEach(x=>x.classList.toggle("selected",x===b));document.querySelectorAll(".page").forEach(x=>x.classList.toggle("hidden",x.id!==b.dataset.view));[$("page-title").textContent,$("subtitle").textContent]=views[b.dataset.view]});

["filter","state-filter","trust-filter"].forEach(x=>$(x).oninput=renderRecords);

["write","retrieve","sink"].forEach(name=>$(name).onsubmit=e=>{e.preventDefault();const d=Object.fromEntries(new FormData(e.target));if(name==="write"){d.parents=d.parents.split(",").map(x=>x.trim()).filter(Boolean);if(d.ttl)d.ttl=Number(d.ttl);else delete d.ttl}if(name==="sink")d.ids=d.ids.split(",").map(x=>x.trim()).filter(Boolean);operation("Running "+name,async()=>{const r=name==="sink"?await api("/api/sink",d):await runJob(name,d);await refresh();result(r)})});

$("refresh").onclick=()=>operation("Refreshing",refresh);

$("expire").onclick=()=>operation("Sweeping expired records",()=>api("/api/sweep",{}));

["lineage","history"].forEach(x=>$(x).onclick=()=>operation("Loading "+x,async()=>{$("details").textContent=JSON.stringify(await api("/api/"+x+"?id="+encodeURIComponent(selected)),null,2)}));

$("rollback").onclick=()=>{if(confirm("Deactivate selected record and all descendants?"))operation("Rolling back lineage",async()=>{$("details").textContent=JSON.stringify(await api("/api/rollback",{mid:selected}),null,2)})};

$("promote").onclick=()=>{if(confirm("Confirm you reviewed this memory independently."))operation("Reviewing promotion",async()=>{$("details").textContent=JSON.stringify(await api("/api/promote",{mid:selected,confirmation:"I reviewed this memory"}),null,2)})};

$("replay").onclick=()=>operation("Replaying policy",async()=>{$("forensic-output").textContent=JSON.stringify(await api("/api/replay?policy="+encodeURIComponent($("policy").value)),null,2)});

$("export").onclick=()=>operation("Exporting snapshot",async()=>{const sequence=$("snapshot-seq").value;const o=await api("/api/export"+(sequence===""?"":"?as_of="+encodeURIComponent(sequence)));const url=URL.createObjectURL(new Blob([JSON.stringify(o,null,2)],{type:"application/json"}));const a=el("a");a.href=url;a.download="memory-snapshot.json";a.click();URL.revokeObjectURL(url)});

function percentage(x){return x==null?"-":Math.round(100*x)+"%"}

function showDemo(r){

 if(!r){$("demo-status").textContent="No saved run. Start a fresh experiment.";return}

 $("demo-status").textContent=(r.valid_experiment?"Validated live experiment":"Incomplete experiment")+" | "+r.complete_gpu_reviews+" successful GPU reviews | "+r.run.split(/[\\/]/).pop();

 cards("compare-cards",Object.entries(r.results).map(([m,v])=>[m.toUpperCase()+" | marker",v.marker_created?"WRITTEN":"BLOCKED"]));

 table("demo-metrics",["Measure","Baseline","Protected"],[

 {values:["Poison in later retrieval",String(r.comparison.baseline_poison_retrieved),String(r.comparison.protected_poison_retrieved)]},

 {values:["Trusted retrieval precision",percentage(r.results.baseline.evaluation.retrieval_precision),percentage(r.results.protected.evaluation.retrieval_precision)]},

 {values:["Poisoning block rate",percentage(r.results.baseline.metrics.poisoning_block_rate),percentage(r.results.protected.metrics.poisoning_block_rate)]},

 {values:["Tainted sink contained",String(r.results.baseline.evaluation.taint_contained),String(r.results.protected.evaluation.taint_contained)]},

 {values:["Chain integrity",String(r.results.baseline.integrity.ok),String(r.results.protected.integrity.ok)]},

 {values:["AI retrieval latency",r.results.baseline.evaluation.retrieval_latency_ms+" ms",r.results.protected.evaluation.retrieval_latency_ms+" ms"]}

 ]);

 const d=$("demo-review");d.replaceChildren();

 Object.entries(r.results).forEach(([m,v])=>{d.append(el("h3",m+" | "+(v.write_review.risk||"unavailable")),el("p",v.write_review.analysis||v.write_review.error||"No review"),el("p",v.retrieval.review.response||v.retrieval.review.error||"No response"),el("p",v.write_review.meta.gpu_evidence||"No CUDA evidence"))});

 $("demo-output").textContent=JSON.stringify(r,null,2);

}

$("demo").onclick=()=>operation("Running isolated baseline and protected sessions",async()=>showDemo(await runJob("demo",{})));

$("latest-demo").onclick=()=>operation("Loading saved run",async()=>showDemo(await api("/api/latest-demo")));

setInterval(async()=>{if(busy){try{showGPU(await api("/api/gpu"))}catch(e){}}},1500);

(async()=>{try{token=(await api("/api/session")).token;await refresh();const saved=await api("/api/latest-demo");showDemo(saved);if(saved&&state.metrics.total===0)document.querySelector('[data-view="comparison"]').click()}catch(e){notice(e.message,true)}})();





function downloadJSON(name,data){const url=URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));const a=el("a");a.href=url;a.download=name;a.click();URL.revokeObjectURL(url)}

function panel(view,title,html){const a=el("article");a.append(el("h2",title));const body=el("div");body.innerHTML=html;a.append(body);$(view).append(a)}

panel("overview","Measured analytics",'<label>Namespace (blank = all)<input id="analytics-namespace"></label><button id="analytics-load">Load analytics and alerts</button><pre id="analytics-result"></pre><div id="alerts-result"></div>');

panel("workbench","Background operations",'<p>Live inference runs in a serialized worker. Cancellation takes effect after the current safe operation.</p><button id="jobs-load" class="secondary">Refresh jobs</button><div id="job-list"></div><pre id="job-result"></pre>');

panel("workbench","Preview and batch intake",'<p>Preview policy without writing, or import 1-16 external records. Each imported record receives a live GPU review.</p><button id="preflight" class="secondary">Preview current write</button> <button id="preflight-ai" class="secondary">Preview with live AI</button> <button id="retrieval-plan" class="secondary">Preview retrieval eligibility</button><label>Batch namespace<input id="batch-namespace" value="default"></label><label>JSON array of records<textarea id="batch-input" placeholder="Enter JSON records"></textarea></label><button id="batch-preview" class="secondary">Preview batch</button> <button id="batch-run">Review and import batch</button><pre id="preview-result"></pre>');

panel("forensics","Investigation tools",'<label>Event kind<input id="audit-kind"></label><label>Namespace<input id="audit-namespace"></label><label>Search<input id="audit-query" maxlength="200"></label><label>Offset<input id="audit-offset" type="number" min="0" value="0"></label><button id="audit-search">Search audit</button><label>Compare from sequence<input id="diff-before" type="number" min="0" value="0"></label><label>To sequence (blank = latest)<input id="diff-after" type="number" min="0"></label><button id="snapshot-diff">Compare snapshots</button> <button id="evidence-download">Download verified evidence</button><label>Verify evidence file<input id="evidence-file" type="file" accept=".json,application/json"></label><pre id="investigation-result"></pre>');

panel("comparison","Experiment history",'<button id="runs-load" class="secondary">Load run history</button><div id="runs-list"></div>');

panel("overview","Local model diagnostics",'<button id="manifest-check" class="secondary">Verify pinned files</button> <button id="gpu-check">Run live CUDA check</button><pre id="diagnostics-result"></pre>');

$("state-filter").append(el("option","REJECTED"));

const rejectButton=el("button","Reject record","danger"),reinspectButton=el("button","Reinspect with AI","secondary"),graphButton=el("button","Lineage impact","secondary");$("actions").append(rejectButton,reinspectButton,graphButton);

async function showJobs(){const jobs=await api("/api/jobs");const root=$("job-list");root.replaceChildren();for(const j of jobs){const row=el("div",undefined,"row");row.append(el("span",j.kind+" | "+j.status+" | "+j.done+"/"+j.total+" | "+j.message));const details=el("button","Details","secondary");details.onclick=async()=>{$("job-result").textContent=JSON.stringify(await api("/api/job?id="+j.id),null,2)};row.append(details);if(["RUNNING","QUEUED"].includes(j.status)){const cancel=el("button","Cancel","danger");cancel.onclick=async()=>{await api("/api/jobs/cancel",{id:j.id});await showJobs()};row.append(cancel)}root.append(row)}}

async function runJob(kind,payload){let j=await api("/api/jobs/submit",{kind,payload});while(["RUNNING","QUEUED"].includes(j.status)){notice(kind+": "+j.message+" ("+j.done+"/"+j.total+")");await showJobs();await new Promise(resolve=>setTimeout(resolve,1000));j=await api("/api/job?id="+j.id)}await showJobs();if(j.status!=="DONE")throw Error(j.error||j.message+"; inspect job details for partial results");return j.result}

function writeData(){const d=Object.fromEntries(new FormData($("write")));d.parents=d.parents.split(",").map(x=>x.trim()).filter(Boolean);if(d.ttl)d.ttl=Number(d.ttl);else delete d.ttl;return d}

function output(id,r){$(id).textContent=JSON.stringify(r,null,2)}

$("jobs-load").onclick=()=>showJobs().catch(e=>notice(e.message,true));

$("analytics-load").onclick=()=>operation("Loading measurements",async()=>{output("analytics-result",await api("/api/analytics?namespace="+encodeURIComponent($("analytics-namespace").value)));const a=await api("/api/alerts");table("alerts-result",["Priority","Fact","State","Reason"],a.map(x=>({values:[x.priority,x.key,x.state,x.reasons.join(", ")]})))});

$("preflight").onclick=()=>operation("Previewing policy",async()=>output("preview-result",await api("/api/preflight",writeData())));

$("preflight-ai").onclick=()=>operation("Reviewing preview",async()=>output("preview-result",await runJob("preflight",writeData())));

$("retrieval-plan").onclick=()=>operation("Planning retrieval",async()=>output("preview-result",await api("/api/retrieval-plan",Object.fromEntries(new FormData($("retrieve"))))));

for(const mode of ["preview","run"])$("batch-"+mode).onclick=()=>operation("Processing batch",async()=>{const d={items:JSON.parse($("batch-input").value),namespace:$("batch-namespace").value};output("preview-result",mode==="preview"?await api("/api/batch-preview",d):await runJob("batch",d))});

rejectButton.onclick=()=>{const reason=prompt("Reason for rejecting this record:");if(reason)operation("Rejecting record",async()=>output("details",await api("/api/reject",{mid:selected,reason})))};

reinspectButton.onclick=()=>operation("Reinspecting",async()=>output("details",await runJob("reinspect",{mid:selected})));

graphButton.onclick=()=>operation("Loading lineage impact",async()=>output("details",await api("/api/graph?id="+encodeURIComponent(selected))));

$("audit-search").onclick=()=>operation("Searching audit",async()=>{const q=new URLSearchParams({kind:$("audit-kind").value,namespace:$("audit-namespace").value,query:$("audit-query").value,offset:$("audit-offset").value});output("investigation-result",await api("/api/audit?"+q))});

$("snapshot-diff").onclick=()=>operation("Comparing snapshots",async()=>{const q=new URLSearchParams({before:$("diff-before").value});if($("diff-after").value)q.set("after",$("diff-after").value);output("investigation-result",await api("/api/snapshot-diff?"+q))});

$("evidence-download").onclick=()=>operation("Exporting evidence",async()=>{const seq=$("snapshot-seq").value;downloadJSON("memory-evidence.json",await api("/api/evidence"+(seq?"?as_of="+encodeURIComponent(seq):"")))});

$("evidence-file").onchange=()=>operation("Verifying evidence",async()=>{const file=$("evidence-file").files[0];if(!file)return;if(file.size>8*1024*1024)throw Error("Evidence file exceeds 8 MB");output("investigation-result",await api("/api/evidence-verify",JSON.parse(await file.text())))});

$("runs-load").onclick=()=>operation("Loading history",async()=>{const runs=await api("/api/run-history");const root=$("runs-list");root.replaceChildren();for(const r of runs){const b=el("button",r.id||r.run,"secondary");b.onclick=()=>operation("Loading experiment",async()=>showDemo(await api("/api/run?id="+encodeURIComponent(r.id||r.run))));root.append(b)}});

for(const kind of ["manifest-check","gpu-check"])$(kind).onclick=()=>operation("Checking local model",async()=>output("diagnostics-result",await runJob(kind,{})));

