"""Independent ACP wire peer. Controlled only through a loopback TCP barrier.
No ACPFlow developer fixture imports. No time.sleep; stdin and control threads
separate cancellation receipt from the test's permission to acknowledge it.
"""
import json, os, socket, sys, threading, uuid
sys.stdin.reconfigure(encoding='utf-8', errors='strict')
sys.stdout.reconfigure(encoding='utf-8', errors='strict')
port = int(sys.argv[1])
lock = threading.Lock()
active = {}
def wire(value):
    with lock:
        print(json.dumps(value, ensure_ascii=False), flush=True)
def response(request, value):
    wire({'jsonrpc':'2.0','id':request['id'],'result':value})
def prompt(request):
    params=request['params']
    text=''.join(x.get('text','') for x in params['prompt'])
    channel=socket.create_connection(('127.0.0.1',port), timeout=20)
    channel.settimeout(20) # watchdog only
    reader=channel.makefile('r', encoding='utf-8')
    writer=channel.makefile('w', encoding='utf-8')
    write_lock=threading.Lock()
    def report(kind):
        with write_lock:
            writer.write(json.dumps({'kind':kind,'prompt':text,'pid':os.getpid(),'session':params['sessionId']})+'\n')
            writer.flush()
    active[params['sessionId']]=report
    report('prompt')
    for line in reader:
        command=json.loads(line)
        if command['op']=='permission':
            wire({'jsonrpc':'2.0','id':'independent-permission','method':'session/request_permission','params':{'sessionId':params['sessionId'],'toolCall':{'toolCallId':'independent-tool','title':'Independent approval','kind':'edit','status':'pending','locations':[{'path':os.path.join(os.getcwd(),'independent.txt')}],'rawInput':{'path':os.path.join(os.getcwd(),'independent.txt'),'content':'independent-write'}},'options':[{'optionId':'allow','name':'Allow once','kind':'allow_once'},{'optionId':'deny','name':'Deny once','kind':'reject_once'}]}})
            continue
        if command['op']=='success':
            wire({'jsonrpc':'2.0','method':'session/update','params':{'sessionId':params['sessionId'],'update':{'sessionUpdate':'agent_message_chunk','content':{'type':'text','text':text.splitlines()[0]}}}})
            response(request,{'stopReason':'end_turn','usage':{'totalTokens':command.get('input',11)+command.get('output',7),'inputTokens':command.get('input',11),'outputTokens':command.get('output',7),'cachedReadTokens':2,'cachedWriteTokens':3},'_meta':{'usage':{'inputTokens':command.get('input',11),'outputTokens':command.get('output',7),'cachedReadTokens':2,'cachedWriteTokens':3}}})
            break
        if command['op']=='fail':
            wire({'jsonrpc':'2.0','id':request['id'],'error':{'code':-32603,'message':'independent controlled failure'}})
            break
        if command['op']=='cancel_ack':
            response(request,{'stopReason':'cancelled','usage':{'totalTokens':6,'inputTokens':5,'outputTokens':1}})
            break
    active.pop(params['sessionId'], None)
    reader.close(); writer.close(); channel.close()
for line in sys.stdin:
    try:
        request=json.loads(line)
        method=request.get('method')
        if method is None:
            if request.get('id')=='independent-permission':
                for report in list(active.values()): report('permission_reply')
            continue
        if method=='initialize':
            response(request,{'protocolVersion':1,'agentCapabilities':{'loadSession':True},'agentInfo':{'name':'independent-foreach-peer','version':'1'}})
        elif method=='session/new': response(request,{'sessionId':str(uuid.uuid4())})
        elif method in ('session/load','session/resume'):
            if len(sys.argv)>2 and sys.argv[2]=='reject-load': wire({'jsonrpc':'2.0','id':request['id'],'error':{'code':-32002,'message':'independent load unavailable'}})
            else: response(request,{})
        elif method=='session/prompt': threading.Thread(target=prompt,args=(request,),daemon=True).start()
        elif method=='session/cancel':
            report=active.get(request['params']['sessionId'])
            if report: report('cancel_seen')
        elif 'id' in request: wire({'jsonrpc':'2.0','id':request['id'],'error':{'code':-32601,'message':'unsupported independent peer method'}})
    except Exception:
        # No arbitrary exception/argv/env text enters the engine log.
        os._exit(70)








