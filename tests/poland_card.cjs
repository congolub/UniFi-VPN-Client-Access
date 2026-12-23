const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(process.argv[2] || 'unified/panel-module.js', 'utf8');
const profile = {id:'2', name:'Offline test profile', healthy:false, phase:'error'};
const state = [{connections:[profile]}];
let cursor = 0;
const fragment = Symbol();
const react = {
  Fragment:fragment,
  createElement(type, props, ...children) {
    assert.ok(type, 'a UI component resolved to an empty export');
    return {type, props, children};
  },
  useState(initial) {
    const index = cursor++;
    if (!(index in state)) state[index] = initial;
    return [state[index], value => {state[index] = value;}];
  },
  useRef: current => ({current}),
  useEffect() {},
};
const modules = {
  602086:react,
  977872:{wA:()=>()=>{},d4:()=>[]},
  43506:{A:()=>'/policies'},
  418905:{u:()=>({themeName:'light'})},
  11203:{Ay:{}},
  206725:{},
  502129:{},
};
const i = id => modules[id] || {A:()=>null};
i.d = () => {};
const context = vm.createContext({i,t:{}});
vm.runInContext(source, context);
const render = () => {cursor=0; return vm.runInContext('Panel({embedded:true})',context);};
function* walk(node) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {for (const item of node) yield* walk(item); return;}
  yield node;
  yield* walk(node.children);
}
const list = [...walk(render())].find(el => el.props?.onOpen);
assert.ok(list);
list.props.onOpen(profile);
const card = [...walk(render())].find(el => el.type === 'aside');
assert.ok(card, 'the offline profile opened its settings drawer');
assert.match(JSON.stringify(card), /Нет соединения/);
