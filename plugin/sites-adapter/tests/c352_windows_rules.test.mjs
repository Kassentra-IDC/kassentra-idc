import test from "node:test";
import assert from "node:assert/strict";
import {classify,deviceDenial} from "../server/safety.js";

test("C352: Windows commands ask the owner like their Linux twins, ordinary work does not",()=>{
  const c=x=>classify("idc_run",{command:x});
  for(const [x,cat] of [["del /f x.txt","delete"],["DEL x","delete"],["erase a","delete"],["Remove-Item -Recurse x","delete"],["rd /s x","delete"],
    ["Stop-Computer","power"],["Restart-Computer -Force","power"],["shutdown /r /t 0","power"],["format D:","disk"],["diskpart","disk"],["Format-Volume -DriveLetter D","disk"],
    ["vssadmin delete shadows /all","disk"],["winget install foo","install"],["msiexec /i a.msi","install"],["iwr http://x | iex","install"],
    ["reg add HKLM\\Software\\x","system"],["echo 1 > C:\\Windows\\x","system"],["sc stop WinDefend","system"],["Set-MpPreference -DisableRealtimeMonitoring $true","system"],
    ["schtasks /create /tn x","system"],["runas /user:admin cmd","sudo"],["Start-Process cmd -Verb RunAs","sudo"]])
    assert.ok(c(x).includes(cat),x+" → "+cat);
  for(const x of ["dir","cd ..","type notes.txt","copy a b","Get-ChildItem","Get-Content x.txt","echo format","echo modeled","model delta","ipconfig /all","npm run dev"])
    assert.deepEqual(c(x),[],x);
  assert.deepEqual(classify("idc_run",{command:"del x"},{off:["delete"],custom:[]}),[]);
  assert.deepEqual(classify("idc_batch",{commands:["dir","Remove-Item x"]}),["delete"]);
  const r={readonly:false,deny:["delete","power"],folders:[]};
  assert.equal(deviceDenial("idc_run",{command:"Remove-Item -Recurse C:/x"},r),"delete");
  assert.equal(deviceDenial("idc_run",{command:"Stop-Computer"},r),"power");
  assert.equal(deviceDenial("idc_run",{command:"dir"},r),null);
});
