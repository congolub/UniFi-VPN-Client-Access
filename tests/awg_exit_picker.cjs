const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const text = fs.readFileSync(process.argv[2] || 'unified/panel-module.js', 'utf8');
const source = text.slice(text.indexOf('function AwgServerPanel()'), text.indexOf('const VPN_SECTIONS'));
const status = {running:false, clients:[
  {id:'a', name:'First', exit_table:180},
  {id:'b', name:'Second', exit_table:181},
], exits:[{table:180,label:'One'}, {table:181,label:'Two'}]};
let index = 0;
let pending;
const sent = [];
const context = vm.createContext({
  React:{useState(initial) {return [index++ === 0 ? status : initial, ()=>{}];}, useEffect(){}},
  h:(type,props,...children)=>({type,props,children}),
  window:{confirm:()=>true},
  fetch:async (_url, request)=>{
    if (request.method === 'POST') sent.push(JSON.parse(request.body));
    return {ok:true, headers:{get:()=> 'test-csrf'}, json:async()=>status};
  },
  Date, Promise,
});
vm.runInContext(source,context);
function* walk(node) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {for (const item of node) yield* walk(item); return;}
  yield node;
  yield* walk(node.children);
}
(async()=>{
  const nodes = [...walk(vm.runInContext('AwgServerPanel()',context))];
  const selects = nodes.filter(el => el.type === 'select' && el.props.name === 'exit');
  assert.deepEqual(selects.map(el => el.props.defaultValue),[180,181]);
  const forms = nodes.filter(el => el.type === 'form' && el.props.key);
  for (const [form, value] of [[forms[0],'181'], [forms[1],'']]) {
    form.props.onSubmit({preventDefault(){},currentTarget:{elements:{namedItem:()=>({value})}}});
    await new Promise(resolve=>setImmediate(resolve));
  }
  assert.deepEqual(sent.map(({action,id,table})=>({action,id,table})),[
    {action:'set-exit',id:'a',table:181},
    {action:'set-exit',id:'b',table:null},
  ]);
})().catch(error=>{console.error(error);process.exitCode=1;});
