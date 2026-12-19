import json,sys
p=json.load(open(sys.argv[1],encoding='utf-8'))
NK="Noordkust"
def hw(i,n,party=NK): return {"id":i,"name":n,"party":party,"device":"hardware"}
def sw(i,n,party): return {"id":i,"name":n,"party":party,"device":"software"}
p.update({"controller_host":"ctl.noordkust.nl","trust":"outside"})
r=p["roles"]
r["root"]["holders"]=[hw("mark","Mark (finance director)"),hw("ingrid","Ingrid (OT manager)"),hw("ruud","Ruud (quality manager)")]
r["bundle"]["holders"]=[sw("signer","signer host","Delta IT")]
r["federation"]["holders"]=[hw("ingrid","Ingrid (OT manager)")]
r["topology"]["holders"]=[hw("sanne","Sanne (Delta IT)","Delta IT"),hw("pieter","Pieter (Emmen maintenance)")]
r["enrolment"]["holders"]=[hw("ingrid","Ingrid (OT manager)"),hw("ruud","Ruud (quality manager)")]
r["timereset"]["holders"]=[hw("mark","Mark (finance director)")]
r["maintainer"]["holders"]=[hw("ingrid","Ingrid (OT manager)"),hw("pieter","Pieter (Emmen maintenance)")]
p["issuers"][0]["holder"]=sw("issuer","issuer host","Delta IT")
p["approvers"]=[{"id":"ingrid","type":"fido","subject":"ingrid","uv":True,"holder":hw("ingrid","Ingrid (OT manager)")},
 {"id":"pieter","type":"fido","subject":"pieter","uv":True,"holder":hw("pieter","Pieter (Emmen maintenance)")}]
p["openers"]=[{"id":"opn","host":"opn.noordkust.nl","admins":"Noordkust quality (Ruud)"}]
p["witnesses"]=[{"id":"nk","name":"witness.noordkust.nl","party":NK,"host":"wit.noordkust.nl","admins":"Noordkust IT","independent":False},
 {"id":"delta","name":"witness.delta.example","party":"Delta IT","host":"wit.delta.example","admins":"Delta operations","independent":True}]
p["witness_k"]=2
p["nodes"]=[{"id":"edge-1","group":"edge","site":"HQ Zwolle"},{"id":"edge-2","group":"edge","site":"HQ Zwolle"},
 {"id":"lly-1","group":"lly","site":"Lelystad"},{"id":"emm-1","group":"emm","site":"Emmen"}]
json.dump(p,open(sys.argv[1],'w',encoding='utf-8',newline='\n'),indent=2)
