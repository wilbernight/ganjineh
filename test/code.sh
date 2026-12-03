#!/bin/bash
# Prints the current 6-digit login code of the test server.
python3 -I -c '
import hmac,hashlib,struct,time,base64,sys
k=base64.b32decode(open(sys.argv[1]).read().strip())
h=hmac.new(k,struct.pack(">Q",int(time.time())//30),hashlib.sha1).digest();o=h[-1]&15
print("%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000))' "$(dirname "$0")/key.txt"
