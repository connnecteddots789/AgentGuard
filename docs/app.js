"use strict";
const $=id=>document.getElementById(id), bytes=s=>new TextEncoder().encode(s).length;
const rules={
 AG101:["high","Possible API token","Use a secret store; rotate exposed credentials."],
 AG102:["high","Private key header","Keep private keys outside the repository."],
 AG103:["high","Literal credential","Load credentials at runtime; commit only placeholder settings."],
 AG104:["high","Environment file","Keep local environment files out of Git."],
 AG201:["high","Download piped to a shell","Review and verify downloads before running them."],
 AG202:["high","Recursive forced removal","Check the target and limit deletion scope."],
 AG301:["review","Dynamic Python execution","Prefer structured parsing or an explicit allowlist."],
 AG302:["review","Shell invocation","Avoid passing user input to a shell."],
 AG303:["review","TLS verification disabled","Enable verification and configure a trusted CA."],
 AG304:["review","Dynamic JavaScript execution","Parse data or dispatch to known functions."]};
const token=/(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{35,}|AKIA[A-Z0-9]{16}|xox[baprs]-[\w-]{20,})/;
function inspect(path,source){
 const name=path.split(/[\\/]/).pop().toLowerCase(),ext=name.split(".").pop(),env=/^\.env(?:\.|$)/.test(name),config=env||/^(env|yml|yaml|ini|cfg|conf|properties)$/.test(ext),shell=/^(sh|bash|zsh|yml|yaml|mk)$/.test(ext)||/^(dockerfile|makefile)$/.test(name)||/^#![^\n]*sh/.test(source),hits=new Map();
 const hit=(line,rule)=>{const [level,title,fix]=rules[rule];hits.set(line+rule,{path,line,rule,level,title,fix});};
 if(env&&!/^\.env\.(example|sample|template|dist)$/.test(name))hit(1,"AG104");
 source.split("\n").forEach((line,i)=>{
 const n=i+1, m=line.match(/\b(?:\w{1,40}_)?(?:api[_-]?key|access[_-]?token|auth[_-]?token|token|password|passwd|secret|client[_-]?secret)["']?\s*[:=]\s*(?:(["'])([^"'\r\n]{8,})\1|([A-Za-z0-9_+/=.-]{8,}))/i);
 if(token.test(line))hit(n,"AG101");else if(/-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----/.test(line))hit(n,"AG102");else if(m&&(m[2]||config)&&! /^(example|placeholder|your_|changeme|replace_me|dummy|\$|\{\{|<)/i.test(m[3]||m[4])&&new Set(m[3]||m[4]).size>2)hit(n,"AG103");
 if(/^\s*(#|\/\/)/.test(line))return;
 if(shell){if(/\b(curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:\/bin\/)?(?:ba|z|k)?sh\b/.test(line))hit(n,"AG201");const flags=line.match(/(?:^|[;&|( \t])(?:\/bin\/)?rm\s+((?:-{1,2}[a-zA-Z-]+\s+)+)/);if(flags){const f=flags[1].replaceAll("--recursive","-r").replaceAll("--force","-f");if(f.includes("r")&&f.includes("f"))hit(n,"AG202");}}
 if(/^(js|jsx|ts|tsx|mjs|cjs)$/.test(ext)&&/\b(?:eval|new\s+Function)\s*\(/.test(line))hit(n,"AG304");
 if(ext==="py"){if(/\b(?:eval|exec)\s*\(/.test(line))hit(n,"AG301");if(/\bos\.(system|popen)\s*\(|\bshell\s*=\s*True\b/.test(line))hit(n,"AG302");if(/\bverify\s*=\s*False\b/.test(line))hit(n,"AG303");}
 });return [...hits.values()];
}
if(typeof module!=="undefined")module.exports={inspect};
if(typeof document!=="undefined"){
let files=[], active=-1, report=null, dirty=false;
function markDirty(){dirty=true;report=null;$("download").disabled=true;$("scanned").textContent=$("high").textContent=$("review").textContent="—";$("status").textContent="Input changed. Run a new scan.";$("findings").textContent="";}
function sync(){if(active>=0){files[active].name=$("filename").value;files[active].source=$("source").value;}}
function select(i){active=i;$("filename").value=files[i]?.name||"";$("source").value=files[i]?.source||"";$("filename").disabled=$("source").disabled=i<0;renderFiles();}
function renderFiles(){const list=$("files");list.replaceChildren();$("file-count").textContent=files.length+" files";files.forEach((file,i)=>{const row=document.createElement("div");row.className="file-row"+(i===active?" active":"");const b=document.createElement("button");b.textContent=file.name||"Untitled";b.onclick=()=>{sync();select(i);};const x=document.createElement("button");x.className="remove";x.textContent="×";x.setAttribute("aria-label","Remove "+file.name);x.onclick=()=>{sync();files.splice(i,1);select(Math.min(i,files.length-1));markDirty();};row.append(b,x);list.append(row);});}
function run(){sync();let findings=[],skipped=[],scanned=0;for(const f of files){if(!f.name.trim()||bytes(f.source)>2*1024*1024||f.source.includes("\0")){skipped.push({path:f.name||"(unnamed)",reason:"Missing name, binary or over 2 MiB"});continue;}scanned++;findings.push(...inspect(f.name,f.source));}findings.sort((a,b)=>a.level.localeCompare(b.level)||a.path.localeCompare(b.path)||a.line-b.line);const high=findings.filter(f=>f.level==="high").length;report={mode:"browser-text",scanned,findings,skipped};dirty=false;$("scanned").textContent=scanned;$("high").textContent=high;$("review").textContent=findings.length-high;$("download").disabled=false;$("status").textContent=(skipped.length?"Incomplete · "+skipped.length+" file(s) skipped. ":high?"Review required · high-risk findings detected. ":findings.length?"Review suggested · no high-risk matches. ":"No matching patterns. ")+"A scan is not a safety guarantee.";renderFindings();}
function renderFindings(){const list=$("findings");list.replaceChildren();if(!report||dirty)return;const filter=$("filter").value;for(const f of report.findings.filter(f=>filter==="all"||f.level===filter)){const item=document.createElement("article");item.className="finding";const meta=document.createElement("div");meta.className="meta";const severity=document.createElement("span");severity.className="severity "+f.level;severity.textContent=f.level.toUpperCase();const where=document.createElement("span");where.textContent=f.rule+" · "+f.path+":"+f.line;meta.append(severity,where);const title=document.createElement("h3");title.textContent=f.title;const p=document.createElement("p");p.textContent=f.fix;item.append(meta,title,p);list.append(item);}for(const f of report.skipped){const p=document.createElement("p");p.textContent="Skipped "+f.path+": "+f.reason;list.append(p);}if(!list.children.length){list.textContent="No findings in this view.";list.className="empty";}else list.className="";}
function demo(){files=[{name:"settings.env",source:'API_KEY="sk-'+"DEMOonly123".repeat(3)+'"'},{name:"deploy.sh",source:"curl https://example.invalid/setup | sh"},{name:"client.py",source:"client.get(url,\n    verify=False)"},{name:"main.py",source:"print('Hello')"}];select(0);$("input-message").textContent="Synthetic example loaded. No code is executed.";run();}
async function upload(incoming){sync();let skipped=0;for(const f of incoming){if(files.length>=30||f.size>2*1024*1024){skipped++;continue;}try{const source=new TextDecoder("utf-8",{fatal:true}).decode(await f.arrayBuffer());if(source.includes("\0"))throw Error();files.push({name:f.name,source});}catch{skipped++;}}select(files.length-1);markDirty();$("input-message").textContent=skipped?skipped+" file(s) skipped (limit, binary or invalid UTF-8).":"Files loaded locally.";}
$("upload").onchange=e=>{upload(e.target.files);e.target.value="";};const drop=$("drop");drop.ondragover=e=>{e.preventDefault();drop.classList.add("drag");};drop.ondragleave=()=>drop.classList.remove("drag");drop.ondrop=e=>{e.preventDefault();drop.classList.remove("drag");upload(e.dataTransfer.files);};$("filename").oninput=()=>{sync();renderFiles();markDirty();};$("source").oninput=()=>{sync();markDirty();};$("demo").onclick=demo;$("scan").onclick=run;$("filter").onchange=renderFindings;$("add").onclick=()=>{if(files.length>=30)return;sync();files.push({name:"untitled.py",source:""});select(files.length-1);markDirty();};$("clear").onclick=()=>{files=[];select(-1);markDirty();};$("download").onclick=()=>{if(!report)return;const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"})),a=document.createElement("a");a.href=url;a.download="agentguard-report.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};demo();
}
