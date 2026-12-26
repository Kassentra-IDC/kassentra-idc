// Private QA MCP and owner enrollment/revoke/inventory.
// Existing device pin is not authority to read; LinuxGrant is independent.
import contactEntry from "./owner-enrollment-entry.js";
import linuxRead from "./linux-read-entry.js";
const contactRoutes=new Set(["/owner-enroll","/owner-enroll/request","/owner-enroll/approve","/owner-enroll/revoke","/owner-pair/devices"]);
export default {fetch(request,env){
  const path=new URL(request.url).pathname;
  if(contactRoutes.has(path))return contactEntry.fetch(request,env);
  // Preserve the original pin, but use a separately bounded grant and key.
  const linuxEnv={DB:env.DB,KASSENTRA_LINUX_READ_DEVICE:env.KASSENTRA_OWNER_ENROLL_DEVICE,
    KASSENTRA_LINUX_READ_DIGEST:env.KASSENTRA_OWNER_ENROLL_DIGEST,
    KASSENTRA_LINUX_READ_UNTIL:env.KASSENTRA_LINUX_READ_UNTIL,
    KASSENTRA_LINUX_READ_CSRF_KEY:env.KASSENTRA_LINUX_READ_CSRF_KEY};
  return linuxRead.fetch(request,linuxEnv);
}};
