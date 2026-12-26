import test from "node:test";
import assert from "node:assert/strict";
import {LANGUAGES,DEFAULT_LANGUAGE,MESSAGES,pickLanguage,dirOf,requestTranslator} from "../server/i18n.js";
import {pairingPage} from "../worker/pairing-page.js";
import entry from "../server/entry.js";
import {openDatabase} from "../server/node.mjs";

const placeholders=s=>[...String(s).matchAll(/\{(\w+)\}/g)].map(m=>m[1]).sort().join(",");

test("dictionary covers 10 languages with identical keys, values and placeholders",()=>{
  const baseKeys=Object.keys(MESSAGES.en).sort();
  assert.deepEqual([...LANGUAGES].sort(),["ar","de","en","es","fr","he","pt-BR","ru","uk","zh-Hans"]);
  assert.ok(baseKeys.length>=180,"expected the full server page dictionary");
  for(const lang of LANGUAGES){
    const table=MESSAGES[lang];
    assert.ok(table,"missing table "+lang);
    assert.deepEqual(Object.keys(table).sort(),baseKeys,"keys differ for "+lang);
    for(const key of baseKeys){
      assert.equal(typeof table[key],"string",lang+"."+key+" must be a string");
      assert.ok(table[key].trim().length>0,lang+"."+key+" is empty");
      assert.equal(placeholders(table[key]),placeholders(MESSAGES.en[key]),"placeholders differ for "+lang+"."+key);
    }
  }
});

test("Accept-Language picks the app language, falls back to en and marks RTL",()=>{
  assert.equal(DEFAULT_LANGUAGE,"en");
  assert.equal(pickLanguage(""),"en");
  assert.equal(pickLanguage(undefined),"en");
  assert.equal(pickLanguage("xx-YY"),"en");
  assert.equal(pickLanguage("zh-Hant"),"en");
  assert.equal(pickLanguage("en-US,en;q=0.9"),"en");
  assert.equal(pickLanguage("ru-RU,ru;q=0.9,en;q=0.8"),"ru");
  assert.equal(pickLanguage("uk"),"uk");
  assert.equal(pickLanguage("he-IL"),"he");
  assert.equal(pickLanguage("iw"),"he");
  assert.equal(pickLanguage("es-MX"),"es");
  assert.equal(pickLanguage("pt-PT"),"pt-BR");
  assert.equal(pickLanguage("pt-BR"),"pt-BR");
  assert.equal(pickLanguage("de-AT"),"de");
  assert.equal(pickLanguage("fr-CA"),"fr");
  assert.equal(pickLanguage("ar"),"ar");
  assert.equal(pickLanguage("zh-CN"),"zh-Hans");
  assert.equal(pickLanguage("zh-Hans-CN"),"zh-Hans");
  assert.equal(pickLanguage("fr;q=0.4,de;q=0.8"),"de");
  assert.equal(pickLanguage("fr;q=0,de;q=0.5"),"de");
  assert.equal(pickLanguage("ru;q=0,he;q=0.7"),"he");
  for(const lang of LANGUAGES){
    const tr=requestTranslator(new Request("https://x/",{headers:{"accept-language":lang}}));
    assert.equal(tr.lang,lang);
    assert.equal(tr("allow"),MESSAGES[lang].allow);
    assert.equal(tr.t("allow"),MESSAGES[lang].allow);
    assert.equal(tr.dir,lang==="he"||lang==="ar"?"rtl":"ltr");
    assert.ok(tr("owner.open_hint").length>10);
  }
  assert.equal(dirOf("he"),"rtl");
  assert.equal(dirOf("ar"),"rtl");
  assert.equal(dirOf("ru"),"ltr");
});

test("server pages follow Accept-Language and set html lang and dir",async t=>{
  const {sqlite,db}=openDatabase(":memory:");t.after(()=>sqlite.close());
  const env={DB:db,IDC_PUBLIC_ORIGIN:"https://idc.example.test",IDC_OWNER_KEY_SHA256:"0".repeat(64)};
  for(const lang of LANGUAGES){
    const res=await entry.fetch(new Request("https://idc.example.test/login",{headers:{"accept-language":lang}}),env);
    assert.equal(res.status,200);
    const html=await res.text();
    assert.ok(html.includes('<html lang="'+lang+'" dir="'+(lang==="he"||lang==="ar"?"rtl":"ltr")+'">'),"html lang/dir for "+lang);
    assert.ok(html.includes(MESSAGES[lang]["login.title"]),"title for "+lang);
    assert.ok(html.includes(MESSAGES[lang]["login.submit"]),"submit for "+lang);
    assert.ok(html.includes(MESSAGES[lang]["owner_key"]),"key field for "+lang);
  }
  const noHeader=await entry.fetch(new Request("https://idc.example.test/login"),env);
  const fallback=await noHeader.text();
  assert.ok(fallback.includes('<html lang="en" dir="ltr">'));
  assert.ok(fallback.includes(MESSAGES.en["login.title"]));
  const unknown=await entry.fetch(new Request("https://idc.example.test/login",{headers:{"accept-language":"xx-YY"}}),env);
  assert.ok((await unknown.text()).includes(MESSAGES.en["login.title"]));
  const he=await entry.fetch(new Request("https://idc.example.test/login",{headers:{"accept-language":"he-IL,he;q=0.9"}}),env);
  assert.ok((await he.text()).includes('<html lang="he" dir="rtl">'));
});

test("pairing page uses the chosen language and RTL",async()=>{
  for(const lang of ["he","ar"]){
    const html=await pairingPage("/pair",lang).text();
    assert.ok(html.includes('<html lang="'+lang+'" dir="rtl">'));
    assert.ok(html.includes(MESSAGES[lang]["pair.subtitle"]));
  }
  const ru=await pairingPage("/pair","ru").text();
  assert.ok(ru.includes('<html lang="ru" dir="ltr">'));
  assert.ok(ru.includes(MESSAGES.ru["pair.subtitle"]));
});
