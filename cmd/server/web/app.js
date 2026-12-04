const $=id=>document.getElementById(id);let state={Devices:{},Tunnels:{},Sites:{}};
async function api(path,method="GET",data){const r=await fetch("/api/"+path,{method,headers:{"Content-Type":"application/json","X-Link-Request":"1"},body:data===undefined?undefined:JSON.stringify(data)});if(!r.ok)throw Error(await r.text());return r.json()}
function showError(e){$("message").textContent=e.message}
function node(tag,text){const n=document.createElement(tag);n.textContent=text;return n}
function btn(text,action){const n=node("button",text);n.onclick=()=>Promise.resolve(action()).catch(showError);return n}
function entry(parent,text,actions=[]){const row=node("div","");row.className="entry";row.append(node("span",text),...actions);parent.append(row)}
function active(d){return !d.Revoked&&Date.now()-Date.parse(d.LastSeen)<20000}
function fill(form,obj){for(const [k,v] of Object.entries(obj)){const f=form.elements[k];if(f){if(f.type==="checkbox")f.checked=v;else f.value=v}}}
function options(select,includeEmpty){const prev=select.value;select.replaceChildren();if(includeEmpty){const o=node("option","无");o.value="";select.append(o)}for(const d of Object.values(state.Devices)){if(d.Revoked)continue;const o=node("option",d.Name+" · "+d.OS);o.value=d.ID;select.append(o)}if([...select.options].some(o=>o.value===prev))select.value=prev}
async function refresh(){state=await api("state");$("login").hidden=true;$("dashboard").hidden=false;$("logout").hidden=false;
const devices=Object.values(state.Devices),tunnels=Object.values(state.Tunnels),sites=Object.values(state.Sites);
$("stats").replaceChildren(...["在线设备 "+devices.filter(active).length+"/"+devices.length,"启用穿透 "+tunnels.filter(t=>t.Enabled).length,"网站 "+sites.length].map(s=>node("div",s)));
$("devices").replaceChildren(node("h2","设备管理"));for(const d of devices)entry($("devices"),d.Name+" · "+d.OS+" · "+(d.Revoked?"已撤销":active(d)?"在线":"离线")+" · "+(d.Status||"等待反馈"),d.Revoked?[]:[btn("撤销",async()=>{if(confirm("撤销该设备？")){await api("revoke/"+d.ID,"POST",{});await refresh()}})]);
$("diagnosticList").replaceChildren();for(const d of devices)entry($("diagnosticList"),d.Name+" · "+(active(d)?(d.LatencyMS||0)+" ms · 管理 API":"离线")+" · "+(d.Status||"无反馈"));
const tf=$("tunnelForm");options(tf.elements.Device,false);options(tf.elements.Visitor,true);
$("tunnelList").replaceChildren();for(const t of tunnels){const priv=["auto","relay","p2p"].includes(t.Mode);entry($("tunnelList"),t.Name+" · "+(state.Devices[t.Device]?.Name||"?")+" · "+t.Mode+" · "+t.LocalIP+":"+t.LocalPort+" → "+(priv?"127.0.0.1:":"公网端口 ")+t.Port+" · "+(t.Enabled?"已启用":"已停用"),[btn("编辑",()=>fill(tf,t)),btn(t.Enabled?"停用":"启用",async()=>{await api("tunnel","POST",{...t,Enabled:!t.Enabled});await refresh()}),btn("删除",async()=>{if(confirm("删除穿透？")){await api("tunnel/"+t.ID,"DELETE");await refresh()}})])}
$("siteList").replaceChildren();for(const s of sites)entry($("siteList"),s.Domain+" → "+s.Upstream+" · "+(s.Enabled?"已启用":"已停用"),[btn("编辑",()=>fill($("siteForm"),s)),btn(s.Enabled?"停用":"启用",async()=>{await api("site","POST",{...s,Enabled:!s.Enabled});await refresh()}),btn("删除",async()=>{if(confirm("删除网站？")){await api("site/"+s.ID,"DELETE");await refresh()}})]);
}
$("loginform").onsubmit=async e=>{e.preventDefault();try{await api("login","POST",{Key:$("key").value});$("key").value="";await refresh();$("message").textContent=""}catch(e){showError(e)}};
$("logout").onclick=async()=>{await api("logout","POST",{});location.reload()};
document.querySelectorAll("[data-tab]").forEach(b=>b.onclick=()=>{
  for(const id of ["devices","tunnels","sites","diagnostics","settings"])$(id).hidden=id!==b.dataset.tab;
  if(b.dataset.tab==="settings")api("mesh/status").then(s=>{$("meshSettings").hidden=!s.enabled;if(s.enabled)return refreshMesh()}).catch(showError);
});
for(const [id,path] of [["tunnelForm","tunnel"],["siteForm","site"]]){$(id).onsubmit=async e=>{e.preventDefault();try{const f=e.currentTarget;const o=Object.fromEntries(new FormData(f));o.Enabled=f.elements.Enabled.checked;if(path==="tunnel"){o.LocalPort=Number(o.LocalPort);o.Port=Number(o.Port);if(["tcp","udp"].includes(o.Mode)){o.Visitor="";if(!confirm("将服务暴露到公网？"))return}}await api(path,"POST",o);f.reset();await refresh();$("message").textContent=""}catch(e){showError(e)}}}
$("backup").onclick=async()=>{try{const b=new Blob([JSON.stringify(await api("backup"),null,2)],{type:"application/json"});const u=URL.createObjectURL(b);const a=node("a","");a.href=u;a.download="sindrelink-backup.json";a.click();URL.revokeObjectURL(u)}catch(e){showError(e)}};
refresh().catch(()=>{});setInterval(()=>{if(!$("dashboard").hidden)refresh().catch(showError)},5000);

$("restore").onchange=async e=>{try{const f=e.target.files[0];if(!f)return;if(f.size>1048576)throw Error("配置过大");if(!confirm("替换全部穿透和网站配置？"))return;await api("restore","POST",JSON.parse(await f.text()));await refresh()}catch(e){showError(e)}finally{e.target.value=""}};
let meshCodeTimer;
$("meshInvite").onclick=async()=>{
  const b=$("meshInvite"), output=$("meshCode");
  b.disabled=true;
  try{
    const {code,expires}=await api("mesh/invite","POST",{});
    const until=Date.parse(expires);
    output.textContent=code+"（"+new Date(until).toLocaleTimeString()+" 到期）";
    clearTimeout(meshCodeTimer);
    meshCodeTimer=setTimeout(()=>{output.textContent="入网码已到期"},Math.max(0,until-Date.now()));
  }catch(e){showError(e)}finally{b.disabled=false}
};

async function refreshMesh(){
  const {devices}=await api("mesh/devices");
  const list=$("meshDevices");
  list.replaceChildren();
  if(!devices.length){list.append(node("p","暂无组网设备"));return}
  for(const d of devices){
    const name=d.name||"未命名设备", ips=d.addresses||[];
    const buttons=[];
    if(ips.length)buttons.push(btn("复制地址",async()=>{await navigator.clipboard.writeText(ips[0]);$("message").textContent="地址已复制"}));
    buttons.push(btn("移除",async()=>{
      if(!confirm("将 "+name+" 移出私有网络？重新入网需要新码。"))return;
      await api("mesh/devices/"+encodeURIComponent(d.id),"DELETE");
      await refreshMesh();
    }));
    entry(list,name+" · "+(d.online?"在线":"离线")+" · "+(ips.join(" / ")||"暂无地址"),buttons);
  }
}
$("refreshMesh").onclick=()=>refreshMesh().catch(showError);
