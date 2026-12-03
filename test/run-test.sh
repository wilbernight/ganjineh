#!/bin/bash
# Test on this Mac: one server, an admin view and two client views.
#   admin (the server PC itself):        http://localhost:18080
#   client "حسابداری" (IP 10.6.0.72):    http://localhost:18081
#   client without a name (10.6.0.99):   http://localhost:18082
# Test password: testpass1   Login code: run  test/code.sh
cd "$(dirname "$0")/.."
go build -tags demo -o test/lfs-test . || exit 1
pkill -f "test/lfs-test" 2>/dev/null; sleep 1
mkdir -p test/data
printf 'testpass1\ntestpass1\n\n' > test/.answers
( cat test/.answers; sleep 86400 ) | ./test/lfs-test -data test/data -port 18080 -show-key \
  -demo-clients "18081=10.6.0.72,18082=10.6.0.99" > test/server.log 2>&1 &
sleep 3
k=$(grep -m1 "Manual key" test/server.log | sed 's/.*: //; s/ //g'); [ -n "$k" ] && echo "$k" > test/key.txt
echo "Server running. Admin: http://localhost:18080   Client: http://localhost:18081   Guest: http://localhost:18082"
echo "Login code: $(test/code.sh)"
