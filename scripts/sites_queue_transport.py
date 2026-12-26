"""Bounded outbound HTTPS for the C31 fixture queue. No implicit HTTP replay."""
import http.client
import json
import ssl
import time
from urllib.parse import urlsplit
from sites_queue_bridge import POLL, RESULT, BLOB, UUID

class RetryableTransport(Exception):
    """Network outage or temporary upstream rejection; retry only via Bridge.step."""

class FatalTransport(Exception):
    """Authentication, TLS trust, configuration or protocol failure: stop."""

class HTTPSQueue:
    def __init__(self, origin, token, service, *, context=None, device_id=None, grant_until=None, shift_id=None):
        u=urlsplit(origin)
        if (u.scheme!="https" or not u.hostname or u.username or u.password
                or u.path not in ("","/") or u.query or u.fragment):
            raise ValueError("HTTPS origin required")
        self.host,self.port=u.hostname,u.port or 443
        self.context=context or ssl.create_default_context()
        if not self.context.check_hostname or self.context.verify_mode!=ssl.CERT_REQUIRED:
            raise ValueError("TLS verification required")
        self.token,self.service=token,service
        if device_id is not None and (not isinstance(device_id,str) or not UUID.fullmatch(device_id)):
            raise ValueError("invalid device identity")
        self.device_id=device_id
        if grant_until is not None and (device_id is None or type(grant_until) is not int or not 0 < grant_until < 2**53):
            raise ValueError("invalid grant deadline")
        if shift_id is not None and (type(shift_id) is not int or grant_until is None or not 0<shift_id<=grant_until):
            raise ValueError("invalid shift identity")
        self.shift_id=shift_id if shift_id is not None else grant_until
        self.grant_until=grant_until
        self.poll_waited=False

    def grant(self):
        """Release mode: current owner-signed shift deadline (ms) or None."""
        if self.device_id is None:raise FatalTransport("device identity required")
        reply=self._post("/device-agent/grant",{"token":self.token,"device_id":self.device_id})
        until=reply.get("grant_until") if isinstance(reply,dict) else False
        if until is not None and (type(until) is not int or not 0<until<2**53):
            raise FatalTransport("invalid grant response")
        if until is not None:
            epoch=reply.get("shift_id",until)  # legacy servers use one immutable deadline
            if type(epoch) is not int or not 0<epoch<=until:
                raise FatalTransport("invalid shift identity")
            if self.grant_until is not None:
                if epoch!=self.shift_id:return None
                self.grant_until=until
            else:
                self.shift_id=epoch
        return until
    def __call__(self,path,body):
        if path not in (POLL,RESULT,BLOB) or "token" in body or "device_id" in body or "grant_until" in body:
            raise FatalTransport("invalid route or body")
        payload={**body,"token":self.token}
        if self.device_id is not None:
            payload["device_id"]=self.device_id
            if self.grant_until is not None:payload["grant_until"]=self.shift_id
            path="/device-agent/poll" if path==POLL else "/device-agent/blob" if path==BLOB else "/device-agent/result"
        elif path==BLOB:
            raise FatalTransport("blob requires device identity")
        return self._post(path,payload,65536 if path=="/device-agent/blob" else 4096)
    def _post(self,path,payload,limit=4096):
        data=json.dumps(payload,allow_nan=False).encode()
        if len(data)>limit:
            raise FatalTransport("request too large")
        poll=path=="/device-agent/poll"
        wait=25 if poll or (path=="/device-agent/grant" and self.grant_until is None) else 0
        timeout=35 if wait else 6
        if poll and self.grant_until is not None:
            remaining=self.grant_until/1000-time.time()
            if remaining<=0.1:
                if self.grant() is None:raise FatalTransport("HTTP 403")
                remaining=self.grant_until/1000-time.time()
                if remaining<=0.1:raise FatalTransport("HTTP 403")
            timeout=min(timeout,remaining-0.1)
            wait=min(wait,max(0,int(timeout-1)))
        started=time.monotonic()
        conn=http.client.HTTPSConnection(self.host,self.port,timeout=timeout,context=self.context)
        try:
            headers={"Content-Type":"application/json","Accept":"application/json"}
            if path in (POLL,"/device-agent/poll"):headers["X-IDC-Operations"]="idc"
            if self.service:headers["OAI-Sites-Authorization"]="Bearer "+self.service
            if wait:headers["X-IDC-Wait"]=str(wait)
            conn.request("POST",path,data,headers)
            response=conn.getresponse()
            if response.status in (408,429) or 500<=response.status<=599:
                raise RetryableTransport("HTTP "+str(response.status))
            # Only the Worker JSON 401 may mean an owner grant is pending.
            if response.status==401 and response.headers.get_content_type()!="application/json":
                raise FatalTransport("hosting authorization failed")
            if response.status!=200:
                raise FatalTransport("HTTP "+str(response.status))
            if response.headers.get_content_type()!="application/json":
                raise FatalTransport("unexpected content type")
            # Only successful, epoch-pinned requests can refresh this shift.
            if self.grant_until is not None and path!="/device-agent/grant":
                end=response.headers.get("X-IDC-Deadline")
                if isinstance(end,str):
                    if not end.isascii() or not end.isdecimal() or len(end)>16 or not self.shift_id<=int(end)<2**53:
                        raise FatalTransport("invalid shift deadline")
                    self.grant_until=int(end)
            response_limit=49152 if poll else 16384
            raw=response.read(response_limit+1)
            # Immediate Workers and older hosts still need idle pacing.
            if poll:self.poll_waited=response.headers.get("X-IDC-Waited")=="1" or time.monotonic()-started>=1
            if len(raw)>response_limit:
                raise FatalTransport("response too large")
            try:
                return json.loads(raw)
            except (ValueError,UnicodeError):
                raise FatalTransport("invalid JSON") from None
        except ssl.SSLCertVerificationError:
            raise FatalTransport("TLS trust failure") from None
        except ssl.SSLEOFError:
            raise RetryableTransport("network") from None
        except ssl.SSLError:
            raise FatalTransport("TLS failure") from None
        except (OSError,http.client.HTTPException):
            raise RetryableTransport("network") from None
        finally:
            conn.close()

def drive(bridge,duration,emit,*,check=lambda:None,monotonic=time.monotonic,sleep=time.sleep):
    """Single flight; retry only the state machine, never an individual POST."""
    end=monotonic()+duration
    delay=1
    last_error=None
    while monotonic()<end:
        check()
        try:
            state=bridge.step()
        except RetryableTransport as exc:
            # Only fixed messages from HTTPSQueue; no remote body or credentials.
            err=str(exc)
            if err!=last_error:
                emit("REVERSE_ERROR "+err)
                last_error=err
            wait=delay
            delay=min(delay*2,8)
        else:
            if state!="idle":emit("REVERSE_QUEUE "+state)
            if last_error is not None:
                emit("REVERSE_CONNECTED")
                last_error=None
            delay=wait=1
            if state=="idle" and getattr(getattr(bridge,"remote",None),"poll_waited",False):continue
        sleep(min(wait,max(0,end-monotonic())))
