"use strict";
const $ = id => document.getElementById(id);
const icons = {
  Overview:"M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  Files:"M5 3h9l5 5v13H5z M14 3v6h5 M9 13h6 M9 17h4",
  History:"M3 12a9 9 0 1 0 3-7L3 8 M3 3v5h5 M12 7v5l3 2",
  Baseline:"M12 2 3 6v6q0 6 9 10 9-4 9-10V6z M8 12l3 3 5-6",
  Activity:"M2 12h5l3-9 4 18 3-9h5",
  host:"M3 4h18v13H3z M8 21h8 M12 17v4",
  scan:"M3 8V3h5 M16 3h5v5 M3 16v5h5 M16 21h5v-5 M3 12h18",
  export:"M12 3v12 M7 10l5 5 5-5 M4 16v5h16v-5",
  alert:"M12 3 2 21h20z M12 9v5 M12 17v.1"
};
const icon = k=>`<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${icons[k]}"/></svg>`;
const esc = s=>String(s??"").replace(/[&<>"']/g,c=>`&#${c.charCodeAt(0)};`);
const stamp = t=>new Date(t).toLocaleString(undefined,{month:"short",day:"numeric",hour:"2-digit",minute:"2-digit",second:"2-digit"});
const chip = (s,c)=>`<span class="chip ${c}">${esc(s)}</span>`;
const btn = (a,t,c="",i="")=>`<button class="${c}" data-action="${a}">${i?icon(i):""}${t}</button>`;
const metric = (k,v,s,i,c)=>`<div class="metric"><div><span class="icon ${c}">${icon(i)}</span>${k}</div><strong>${v}</strong><small>${s}</small></div>`;
const file = path=>`<div class="file">${icon("Files")}<div><b>${esc(path.split("/").pop())}</b><small title="${esc(path)}">${esc(path.split("/").slice(-2,-1)[0])}/</small></div></div>`;
const table = (columns,rows,empty="No records yet")=>rows.length?`<div class="scroll"><table><thead><tr>${columns.map(k=>`<th>${k}</th>`).join("")}</tr></thead><tbody>${rows.map(r=>`<tr>${r.map(x=>`<td>${x}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`:`<div class="empty">${empty}</div>`;
let token=location.hash.slice(1)||sessionStorage.getItem("secaudit")||"";
history.replaceState(null,"","/");
let state, page="Overview", filter="All", selected, busy=false, timer, preview;
function lock(message=""){
  token="";sessionStorage.removeItem("secaudit");$("drawer").close();
  $("workspace").hidden=true;$("login").hidden=false;$("loginMessage").textContent=message;
  $("token").value="";$("token").focus();
}
function notify(s){
  if($("drawer").open){
    $("problem").textContent=s;return;
  }
  $("toast").textContent=s;$("toast").hidden=false;
  clearTimeout(timer);timer=setTimeout(()=>$("toast").hidden=true,5500);
}
async function api(path,body){
  const r=await fetch("/api/"+path,{method:body?"POST":"GET",headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},body:body?JSON.stringify(body):undefined});
  if(r.status===401){lock("Check the access token and try again.");throw Error("Dashboard locked.");}
  if(!r.ok)throw Error((await r.json().catch(()=>({}))).detail||"Request failed. Check the terminal.");
  return r.json();
}
function modal(content){
  $("details").innerHTML=content+'<p class="error" id="problem" role="alert"></p>';
  if(!$("drawer").open)$("drawer").showModal();
  $("drawer").scrollTop=0;
}
function findings(s){
  const rows=s.findings.filter(f=>filter==="All"||filter===f.kind||(filter==="Open"&&!f.reviewed));
  return table(["File","Finding","Severity","Review status",""],rows.map(f=>[
    file(f.path),esc(f.kind),chip(f.severity,f.severity==="High"?"bad":"warn"),
    chip(f.reviewed?"Reviewed":"Open",f.reviewed?"ok":"warn"),btn("finding:"+f.id,"Details →")
  ]),s.count?"No matching findings":"<h3>No findings</h3><p>All scanned files match the approved baseline and passed the enabled checks.</p>");
}
function overview(s){
  const high=s.findings.filter(f=>f.severity==="High").length;
  const changed=new Set(s.findings.filter(f=>f.current_hash).map(f=>f.path)).size;
  const simulated=s.findings.some(f=>f.path.endsWith("/ssh/sshd_config")&&f.kind==="Modified");
  const intro=state.demo?`<div class="banner ${s.count?"":"clean"}"><div><h3>${simulated?"Demo change detected":s.count?"Review sample files":"Demo files match the baseline"}</h3>
    <p>${simulated?"Root login was enabled in the SSH sample. Your system settings are unchanged.":"Test the scanner using a separate copy of the sample SSH configuration."}</p></div>
    ${simulated?btn("restore","Restore sample"):btn("change","Simulate change")}</div>`:"";
  const options=[...new Set(["All","Open",...s.findings.map(f=>f.kind)])];
  if(!options.includes(filter))filter="All";
  return intro+`<div class="metrics">${metric("Files scanned",s.total,`Baseline v${s.version}`,"Files","info")}
    ${metric("Passed",s.total-changed,"No findings","Baseline","ok")}
    ${metric("Affected paths",s.affected,"Unique paths","Activity",s.affected?"warn":"ok")}
    ${metric("Findings",s.count,`${high} high severity`,"alert",s.count?"bad":"ok")}</div>
    <div class="panel"><div class="bar"><div class="line"><h2>Latest findings</h2>${chip(s.status,s.count?"warn":"ok")}</div>
    <select id="filter" aria-label="Filter findings">${options.map(k=>`<option value="${esc(k)}" ${k===filter?"selected":""}>${k==="All"?"All findings":esc(k)}</option>`).join("")}</select></div>
    <div id="rows">${findings(s)}</div></div>
    <div class="panel"><div class="bar"><h2>Recent scans</h2>${btn("page:History","View history →","link")}</div>${historyTable(state.history.slice(0,3))}</div>`;
}
function historyTable(list){
  return table(["Scan","Time","Trigger","Result","Findings",""],list.map(r=>[
    `<b>#${r.id}</b>`,stamp(r.time),esc(r.source),chip(r.status,r.count?"warn":"ok"),r.count,btn("report:"+r.id,"View report")
  ]));
}
function render(){
  const s=state.latest,b=state.baseline, ready=state.matches;
  $("nav").innerHTML=["Overview","Files","History","Baseline","Activity"].map(k=>btn("page:"+k,k,k===page?"active":"",k)).join("");
  $("host").innerHTML=icon("host")+esc(state.scope.host);
  $("mode").textContent=state.demo?"Demo workspace":"Local monitoring";
  $("scheduler").innerHTML=state.interval?`Scheduled scans<small>Every ${state.interval%60?state.interval+" seconds":state.interval/60+" min"} while running</small>`:"Manual scans";
  const titles={Overview:"Audit overview",Files:"Monitored files",History:"Scan history",Baseline:"Trusted baseline",Activity:"Audit log"};
  let body=`<div class="title"><div><h1>${titles[page]}</h1><p>${s?`Last scan · ${stamp(s.time)} · #${s.id}`:"Waiting for first scan"}</p></div>
   <div class="actions">${s?btn("export:"+s.id,"Export JSON","","export"):""}${ready?btn("scan","Run scan","primary","scan"):""}</div></div>`;
  if(!ready)body+=`<div class="banner"><div><h3>Baseline approval required</h3><p>Check your configured paths and review the current file hashes.</p></div>${btn("preview","Review baseline")}</div>`;
  if(page==="Overview"&&s)body+=overview(s);
  if(page==="Files"&&s)body+=`<div class="panel"><div class="bar"><h2>Latest snapshot</h2><input id="search" type="search" placeholder="Search paths" aria-label="Search paths"></div><div id="files"></div></div>`;
  if(page==="History")body+=`<div class="panel"><div class="bar"><h2>Last 100 scans</h2></div>${historyTable(state.history)}</div>`;
  if(page==="Activity")body+=`<div class="panel">${table(["Time","Event"],state.events.map(e=>[stamp(e.time),esc(e.event)]))}</div>`;
  if(page==="Baseline")body+=`<div class="panel"><div class="bar"><h2>${b?"Version "+b.version:"No approved snapshot"}</h2>${state.demo?chip("Fixed demo baseline","info"):btn("preview","Review new version")}</div>
    <div class="note"><h3>Configured paths</h3>${state.scope.roots.map(p=>`<p><code>${esc(p)}</code></p>`).join("")}</div>
    ${b?`<div class="note">Approved ${stamp(b.time)} · ${esc(b.source)} · HMAC verified</div>`+table(["Approved file","SHA-256"],Object.entries(b.files).map(([p,m])=>[file(p),`<code>${esc(m.sha256)}</code>`])):""}</div>`;
  if(!s&&ready&&["Files","Overview"].includes(page))body+='<div class="panel empty">Run a scan to see the current file state.</div>';
  $("body").innerHTML=body;
  if($("filter"))$("filter").onchange=e=>{filter=e.target.value;$("rows").innerHTML=findings(s);};
  if($("search")){
    const paths=Object.keys(s.files);
    const update=()=>{$("files").innerHTML=table(["Path","Bytes","Mode","SHA-256",""],paths.flatMap((p,i)=>{
      if(!p.toLowerCase().includes($("search").value.toLowerCase()))return [];
      const m=s.files[p];return [[file(p),m.size,esc(m.mode),`<code>${esc(m.sha256.slice(0,14))}…</code>`,btn("file:"+i,"Details")]];
    }),"No matching files");};
    $("search").oninput=update;update();
  }
}
async function refresh(quiet=false){
  const current=token, next=await api("overview");
  if(!current||token!==current)return;
  if(quiet&&state&&state.events[0]?.id===next.events[0]?.id)return;
  state=next;sessionStorage.setItem("secaudit",token);$("login").hidden=true;$("workspace").hidden=false;
  render();
}
async function act(action){
  const [cmd,id]=action.split(":");
  if(cmd==="close")return $("drawer").close();
  if(cmd==="logout")return lock();
  if(cmd==="page"){page=id;render();window.scrollTo(0,0);return;}
  if(cmd==="file"){
    const [p,m]=Object.entries(state.latest.files)[+id];
    return modal(`<h2>File metadata</h2><p>${esc(p)}</p><code>${esc(JSON.stringify(m,null,2))}</code>`);
  }
  if(cmd==="finding"){
    const f=state.latest.findings.find(x=>x.id===+id);
    return modal(`${chip(f.severity,"bad")}<h2>${esc(f.kind)} · SA-${String(f.id).padStart(4,"0")}</h2><p>${esc(f.path)}</p>
      <h3>Recommendation</h3><p>${esc(f.recommendation)}</p>Approved SHA-256<code>${esc(f.expected_hash||"No baseline entry")}</code>
      Current SHA-256<code>${esc(f.current_hash||"Unavailable")}</code>${f.reviewed?chip("Reviewed","ok"):btn("review:"+id,"Mark reviewed","primary")}`);
  }
  if(cmd==="report"||cmd==="export"){
    selected=await api("scans/"+id);
    if(cmd==="report")return modal(`<h2>Scan #${selected.id} · ${esc(selected.status)}</h2><p>${stamp(selected.time)} · Baseline v${selected.version} · ${selected.total} files</p>`+
      selected.findings.map(f=>`<h3>${esc(f.kind)} · ${esc(f.severity)}</h3><p>${esc(f.path)}<br>${esc(f.recommendation)}</p>`).join("")+btn("export:"+id,"Export JSON","primary","export"));
    const a=document.createElement("a");
    a.href=URL.createObjectURL(new Blob([JSON.stringify(selected,null,2)],{type:"application/json"}));
    a.download=`secaudit-${id}.json`;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);return;
  }
  if(cmd==="preview"){
    preview=await api("baselines/preview");
    return modal(`<h2>Approve version ${preview.version}?</h2><p>Verify every file against a trusted copy. This replaces the comparison point for future scans.</p><code>${esc(JSON.stringify(preview,null,2))}</code>`+btn("approve","Approve this snapshot","primary"));
  }
  const routes={scan:"scans",change:"demo/change",restore:"demo/restore",review:`findings/${id}/review`,approve:"baselines"};
  if(!routes[cmd])return;
  await api(routes[cmd],cmd==="approve"?{digest:preview.digest}:{});
  $("drawer").close();filter="All";
  if(cmd!=="review")page="Overview";
  await refresh();notify(cmd==="review"?"Finding marked reviewed.":"Scan complete.");
}
document.addEventListener("click",async e=>{
  const button=e.target.closest("[data-action]");
  if(!button||busy)return;
  busy=true;button.disabled=true;
  try{await act(button.dataset.action);}catch(err){notify(err.message);}
  finally{busy=false;button.disabled=false;}
});
$("auth").onsubmit=async e=>{
  e.preventDefault();token=$("token").value.trim();
  try{await refresh();$("token").value="";}catch(err){$("loginMessage").textContent=err.message;}
};
if(token)refresh().catch(err=>lock(err.message));else lock();
setInterval(()=>{if(token&&!busy&&!$("drawer").open&&!document.hidden&&!$("search")?.value)refresh(true).catch(err=>notify(err.message));},15000);
