#!/usr/bin/env python3
"""Reproducible, documentation-only traffic. No sockets or DNS requests."""
import argparse
from collections import Counter
import hashlib
import json
from math import sin, exp
import random
import socket
import struct
from pathlib import Path
from generate_coursework_capture import block, checksum, option, process_block, ethernet, ipv4, udp, icmp, arp_request

APPS = ["Orchid Browser", "Video Studio", "Cloud Sync", "Workspace", "Mail", "Maps", "Resolver", "Terminal"]
LOCAL = "192.0.2.10"
PAIR = ["02:00:00:00:00:11", "02:00:00:00:00:24"]
START = 1_792_718_400_000_000


def generate(path, seed=109):
    rng = random.Random(seed)
    rows = Counter()
    connections = {}
    with path.open("xb") as f:
        f.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        f.write(block(1, struct.pack("<HHI", 1, 0, 65535)+bytes(4)))
        for pid,name in enumerate(APPS, 6100):
            f.write(process_block(pid,name))

        def send(t, app, remote, inbound, proto, data):
            if proto:
                src,dst = (remote,LOCAL) if inbound else (LOCAL,remote)
                if proto == 6:
                    pseudo=socket.inet_aton(src)+socket.inet_aton(dst)+struct.pack("!BBH",0,6,len(data))
                    data=data[:16]+struct.pack("!H",checksum(pseudo+data))+data[18:]
                frame=ethernet(PAIR[inbound],PAIR[not inbound],0x800,ipv4(src,dst,proto,data,sum(rows.values())%65536))
            else:
                frame=ethernet(PAIR[0],"ff:ff:ff:ff:ff:ff",0x806,arp_request())
            stamp=START+t
            body=struct.pack("<IIIII",0,stamp>>32,stamp&0xffffffff,len(frame),len(frame))+frame+bytes(-len(frame)%4)
            body+=option(2,struct.pack("<I",1 if inbound else 2))
            if app is not None:
                body+=option(0x8001,struct.pack("<I",app))
            f.write(block(6,body+bytes(4)))
            rows[str(proto)]+=1

        def tcp(t, app, remote, src, dst, inbound, flags, payload=b""):
            sequence=connections.setdefault((app,remote,src,dst),[1000,50000])
            a,b=(dst,src) if inbound else (src,dst)
            ack=sequence[not inbound] if flags&16 else 0
            data=struct.pack("!HHIIHHHH",a,b,sequence[inbound],ack,(5<<12)|flags,32768,0,0)+payload
            sequence[inbound]+=len(payload)+int(bool(flags&3))
            send(t,app,remote,inbound,6,data)

        for tick in range(600):
            x=tick/10
            volumes=[2+31*exp(-((x-13)/3)**2)+8*exp(-((x-42)/8)**2),
                     1+11*(x>21)+30*exp(-((x-38)/4.8)**2)+1.5*sin(x),
                     .8+13*exp(-((x-47)/3.1)**2),.3+3*exp(-((x-21)/9)**2),
                     4*exp(-((x-16)/2.5)**2),.12, .32, .17]
            events=[]
            for app,v in enumerate(volumes):
                for _ in range(max(0,int(v+rng.random()))):
                    events.append((rng.randrange(90000),app))
            if tick%70==0:
                send(tick*100000,None,None,False,0,b"")
            last=-1
            for i,(j,app) in enumerate(sorted(events)):
                t=tick*100000+max(j,last+10)
                last=t-tick*100000+6
                base=[30,100,42,110,56,78,53,1][app]
                remote="198.51.100."+str(base+rng.randrange([3,2,1,2,1,2,1,1][app]))
                src=51000+app*100+int(remote.split(".")[-1])%100
                inbound=rng.random() < [.8,.84,.22,.45,.9,.42,.5,.5][app]
                size=rng.randrange(480,1300) if inbound or app==2 else rng.randrange(55,178)
                if app==6:
                    name=b"\x06orchid\x07example\x00"
                    question=name+struct.pack("!HH",1,1)
                    query=struct.pack("!6H",tick,0x100,1,0,0,0)+question
                    reply=struct.pack("!6H",tick,0x8180,1,1,0,0)+question+bytes.fromhex("c00c000100010000003c0004c633641e")
                    send(t,app,remote,False,17,udp(src,53,query))
                    send(t+4,app,remote,True,17,udp(53,src,reply))
                elif app==7:
                    send(t,app,remote,False,1,icmp(8,0,b"qa",608,tick))
                    send(t+5,app,remote,True,1,icmp(0,0,b"qa",608,tick))
                elif app in (1,3):
                    dst=443 if app==1 else 3478
                    send(t,app,remote,inbound,17,udp(*( (dst,src) if inbound else (src,dst)),payload=bytes(size)))
                else:
                    dst=80 if app==5 else 443
                    if (app,remote,src,dst) not in connections:
                        for delta,rx,flags in [(0,False,2),(1,True,18),(2,False,16)]:
                            tcp(t+delta,app,remote,src,dst,rx,flags)
                    if app==5:
                        tcp(t+3,app,remote,src,dst,False,24,b"GET /map HTTP/1.1\r\nHost: orchid.example\r\n\r\n")
                        tcp(t+6,app,remote,src,dst,True,24,b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nMap")
                    else:
                        tcp(t+3,app,remote,src,dst,inbound,24,bytes(size))
    print(json.dumps(dict(input=path.name,frames=sum(rows.values()),synthetic=True,
                          sha256=hashlib.sha256(path.read_bytes()).hexdigest(),by_protocol=rows)))


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("output",type=Path)
    generate(parser.parse_args().output)
