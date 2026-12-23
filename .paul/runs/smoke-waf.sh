#!/usr/bin/env bash
# Live WAFv2 smoke for plan 01-05. Writes pass/fail per AC.
B=http://127.0.0.1:4609/
call() { curl -s -w '\n%{http_code}' -X POST "$B" -H "X-Amz-Target: AWSWAF_20190729.$1" -H 'Content-Type: application/x-amz-json-1.1' -d "$2"; }
body() { call "$1" "$2" | head -n -1; }
code() { call "$1" "$2" | tail -n 1; }
ok=0; bad=0
chk() { if [ "$2" = "$3" ]; then echo "PASS $1 ($3)"; ok=$((ok+1)); else echo "FAIL $1: want [$3] got [$2]"; bad=$((bad+1)); fi; }
has() { case "$2" in *"$3"*) echo "PASS $1"; ok=$((ok+1));; *) echo "FAIL $1: [$3] not in [$2]"; bad=$((bad+1));; esac; }

echo "== AC-1 web acl round trip =="
R=$(body CreateWebACL '{"Name":"prod-acl","Scope":"REGIONAL","Description":"blocks bad traffic","DefaultAction":{"Allow":{}},"Rules":[{"Name":"r1","Priority":0,"Statement":{"ByteMatchStatement":{"SearchString":"x","FieldToMatch":{"UriPath":{}},"TextTransformations":[{"Priority":0,"Type":"NONE"}],"PositionalConstraint":"EXACTLY"}},"VisibilityConfig":{"SampledRequestsEnabled":true,"CloudWatchMetricsEnabled":true,"MetricName":"r1"}}],"VisibilityConfig":{"SampledRequestsEnabled":true,"CloudWatchMetricsEnabled":true,"MetricName":"prod"},"Tags":[{"Key":"env","Value":"prod"}]}')
has "create acl" "$R" '"Name":"prod-acl"'
has "create acl arn" "$R" 'regional/webacl/prod-acl/'
ID=$(echo "$R" | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p')
LOCK=$(echo "$R" | sed -n 's/.*"LockToken":"\([^"]*\)".*/\1/p')
G=$(body GetWebACL "{\"Name\":\"prod-acl\",\"Scope\":\"REGIONAL\",\"Id\":\"$ID\"}")
has "get returns default action" "$G" '"Allow"'
has "get returns rules" "$G" '"ByteMatchStatement"'
has "get returns metric name" "$G" '"MetricName":"prod"'
has "get returns capacity" "$G" '"Capacity"'
chk "get wrong name nonexistent" "$(code GetWebACL "{\"Name\":\"other\",\"Scope\":\"REGIONAL\",\"Id\":\"$ID\"}")" 400
has "get wrong name code" "$(body GetWebACL "{\"Name\":\"other\",\"Scope\":\"REGIONAL\",\"Id\":\"$ID\"}")" 'WAFNonexistentItemException'
L=$(body ListWebACLs '{"Scope":"REGIONAL"}')
has "list regional has acl" "$L" '"prod-acl"'
has "list carries lock token" "$L" '"LockToken"'
has "tags stored on create" "$(body ListTagsForResource "{\"ResourceARN\":\"$(echo "$R" | sed -n 's/.*"ARN":"\([^"]*\)".*/\1/p')\"}")" '"env"'

echo "== AC-2 scope =="
chk "GLOBAL scope 400" "$(code CreateWebACL '{"Name":"x","Scope":"GLOBAL","VisibilityConfig":{"MetricName":"x"}}')" 400
has "GLOBAL scope code" "$(body CreateWebACL '{"Name":"x","Scope":"GLOBAL","VisibilityConfig":{"MetricName":"x"}}')" 'WAFInvalidParameterException'
chk "dup regional 400" "$(code CreateWebACL '{"Name":"prod-acl","Scope":"REGIONAL","VisibilityConfig":{"MetricName":"d"}}')" 400
has "dup regional code" "$(body CreateWebACL '{"Name":"prod-acl","Scope":"REGIONAL","VisibilityConfig":{"MetricName":"d"}}')" 'WAFDuplicateItemException'
C=$(body CreateWebACL '{"Name":"prod-acl","Scope":"CLOUDFRONT","VisibilityConfig":{"MetricName":"cf"}}')
has "cloudfront same name ok" "$C" 'us-east-1:'
has "cloudfront global arn" "$C" 'global/webacl/prod-acl/'
chk "regional list excludes cloudfront" "$(body ListWebACLs '{"Scope":"REGIONAL"}' | grep -o '"Name":"prod-acl"' | wc -l | tr -d ' ')" 1

echo "== AC-3 lock tokens =="
chk "stale token 400" "$(code UpdateWebACL "{\"Name\":\"prod-acl\",\"Scope\":\"REGIONAL\",\"Id\":\"$ID\",\"LockToken\":\"nope\",\"Description\":\"d2\"}")" 400
has "stale token code" "$(body UpdateWebACL "{\"Name\":\"prod-acl\",\"Scope\":\"REGIONAL\",\"Id\":\"$ID\",\"LockToken\":\"nope\",\"Description\":\"d2\"}")" 'WAFOptimisticLockException'
U=$(body UpdateWebACL "{\"Name\":\"prod-acl\",\"Scope\":\"REGIONAL\",\"Id\":\"$ID\",\"LockToken\":\"$LOCK\",\"Description\":\"d2\",\"DefaultAction\":{\"Block\":{}},\"VisibilityConfig\":{\"SampledRequestsEnabled\":false,\"CloudWatchMetricsEnabled\":true,\"MetricName\":\"prod2\"}}")
LOCK2=$(echo "$U" | sed -n 's/.*"NextLockToken":"\([^"]*\)".*/\1/p')
if [ -n "$LOCK2" ] && [ "$LOCK2" != "$LOCK" ]; then echo "PASS update rotates token"; ok=$((ok+1)); else echo "FAIL update rotates token ($U)"; bad=$((bad+1)); fi
chk "reused token 400" "$(code UpdateWebACL "{\"Name\":\"prod-acl\",\"Scope\":\"REGIONAL\",\"Id\":\"$ID\",\"LockToken\":\"$LOCK\",\"Description\":\"d3\"}")" 400
has "update persisted" "$(body GetWebACL "{\"Name\":\"prod-acl\",\"Scope\":\"REGIONAL\",\"Id\":\"$ID\"}")" '"Block"'

echo "== AC-4 ip set cidr =="
I=$(body CreateIPSet '{"Name":"ipset1","Scope":"REGIONAL","IPAddressVersion":"IPV4","Addresses":["203.0.113.10/32"]}')
has "valid cidr ok" "$I" '"ipset1"'
IID=$(echo "$I" | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p')
chk "bare ip 400" "$(code CreateIPSet '{"Name":"ipset2","Scope":"REGIONAL","IPAddressVersion":"IPV4","Addresses":["203.0.113.10"]}')" 400
has "bare ip code" "$(body CreateIPSet '{"Name":"ipset2","Scope":"REGIONAL","IPAddressVersion":"IPV4","Addresses":["203.0.113.10"]}')" 'WAFInvalidParameterException'
has "bare ip field" "$(body CreateIPSet '{"Name":"ipset2","Scope":"REGIONAL","IPAddressVersion":"IPV4","Addresses":["203.0.113.10"]}')" 'IP_ADDRESS'
chk "v6 in v4 400" "$(code CreateIPSet '{"Name":"ipset3","Scope":"REGIONAL","IPAddressVersion":"IPV4","Addresses":["::1/128"]}')" 400
chk "prefix 0 400" "$(code CreateIPSet '{"Name":"ipset4","Scope":"REGIONAL","IPAddressVersion":"IPV4","Addresses":["10.0.0.0/0"]}')" 400
chk "bad version 400" "$(code CreateIPSet '{"Name":"ipset5","Scope":"REGIONAL","IPAddressVersion":"IPV5","Addresses":["10.0.0.0/8"]}')" 400
has "bad version field" "$(body CreateIPSet '{"Name":"ipset5","Scope":"REGIONAL","IPAddressVersion":"IPV5","Addresses":["10.0.0.0/8"]}')" 'IP_ADDRESS_VERSION'

echo "== AC-5 regex + rule group =="
RX=$(body CreateRegexPatternSet '{"Name":"rx","Scope":"REGIONAL","RegularExpressionList":["^a.*$"]}')
has "regex created" "$RX" '"rx"'
RXID=$(echo "$RX" | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p')
RXLOCK=$(echo "$RX" | sed -n 's/.*"LockToken":"\([^"]*\)".*/\1/p')
has "regex get list" "$(body GetRegexPatternSet "{\"Name\":\"rx\",\"Scope\":\"REGIONAL\",\"Id\":\"$RXID\"}")" '"RegexString":"^a.*$"'
body UpdateRegexPatternSet "{\"Name\":\"rx\",\"Scope\":\"REGIONAL\",\"Id\":\"$RXID\",\"LockToken\":\"$RXLOCK\",\"RegularExpressionList\":[\"^b.*$\"]}" > /dev/null
has "regex updated" "$(body GetRegexPatternSet "{\"Name\":\"rx\",\"Scope\":\"REGIONAL\",\"Id\":\"$RXID\"}")" '"RegexString":"^b.*$"'
has "regex listed" "$(body ListRegexPatternSets '{"Scope":"REGIONAL"}')" '"rx"'
RG=$(body CreateRuleGroup '{"Name":"rg","Scope":"REGIONAL","Rules":[{"Name":"r1","Priority":0,"Statement":{"ManagedRuleGroupStatement":{"VendorName":"AWS","Name":"AWSManagedRulesCommonRuleSet"}},"VisibilityConfig":{"SampledRequestsEnabled":true,"CloudWatchMetricsEnabled":true,"MetricName":"r1"}}],"VisibilityConfig":{"SampledRequestsEnabled":true,"CloudWatchMetricsEnabled":true,"MetricName":"rg"}}')
has "rule group created" "$RG" '"rg"'
RGID=$(echo "$RG" | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p')
RGLOCK=$(echo "$RG" | sed -n 's/.*"LockToken":"\([^"]*\)".*/\1/p')
G=$(body GetRuleGroup "{\"Name\":\"rg\",\"Scope\":\"REGIONAL\",\"Id\":\"$RGID\"}")
has "rule group label namespace" "$G" 'awswaf:000000000000:rulegroup:rg:'
has "rule group rules" "$G" '"AWSManagedRulesCommonRuleSet"'

echo "== AC-7 capacity + duplicates =="
CAP=$(body CheckCapacity '{"Scope":"REGIONAL","Rules":[{"Name":"r1","Priority":0,"Statement":{"ByteMatchStatement":{"SearchString":"x","FieldToMatch":{"UriPath":{}},"TextTransformations":[{"Priority":0,"Type":"NONE"}],"PositionalConstraint":"EXACTLY"}},"VisibilityConfig":{"SampledRequestsEnabled":true,"CloudWatchMetricsEnabled":true,"MetricName":"r1"}}]}')
chk "capacity is a number" "$(echo "$CAP" | grep -qE '"Capacity":[0-9]+' && echo yes || echo no)" yes
body CreateRuleGroup '{"Name":"rg2","Scope":"REGIONAL","VisibilityConfig":{"MetricName":"rg2"}}' > /dev/null
chk "dup rule group 400" "$(code CreateRuleGroup '{"Name":"rg2","Scope":"REGIONAL","VisibilityConfig":{"MetricName":"rg2"}}')" 400
has "dup rule group code" "$(body CreateRuleGroup '{"Name":"rg2","Scope":"REGIONAL","VisibilityConfig":{"MetricName":"rg2"}}')" 'WAFDuplicateItemException'

echo "== AC-8 tags =="
ARN_ACL=$(echo "$R" | sed -n 's/.*"ARN":"\([^"]*\)".*/\1/p')
ARN_IP=$(echo "$I" | sed -n 's/.*"ARN":"\([^"]*\)".*/\1/p')
ARN_RX=$(echo "$RX" | sed -n 's/.*"ARN":"\([^"]*\)".*/\1/p')
ARN_RG=$(echo "$RG" | sed -n 's/.*"ARN":"\([^"]*\)".*/\1/p')
for A in "$ARN_ACL" "$ARN_IP" "$ARN_RX" "$ARN_RG"; do
  body TagResource "{\"ResourceARN\":\"$A\",\"Tags\":[{\"Key\":\"team\",\"Value\":\"core\"}]}" > /dev/null
done
has "tags acl" "$(body ListTagsForResource "{\"ResourceARN\":\"$ARN_ACL\"}")" '"team"'
has "tags ipset" "$(body ListTagsForResource "{\"ResourceARN\":\"$ARN_IP\"}")" '"team"'
has "tags regex" "$(body ListTagsForResource "{\"ResourceARN\":\"$ARN_RX\"}")" '"team"'
has "tags rule group" "$(body ListTagsForResource "{\"ResourceARN\":\"$ARN_RG\"}")" '"team"'
body UntagResource "{\"ResourceARN\":\"$ARN_IP\",\"TagKeys\":[\"team\"]}" > /dev/null
has "untag empties" "$(body ListTagsForResource "{\"ResourceARN\":\"$ARN_IP\"}")" '"TagList":[]'
K129=$(printf 'k%.0s' $(seq 1 129))
chk "129 char key 400" "$(code TagResource "{\"ResourceARN\":\"$ARN_RX\",\"Tags\":[{\"Key\":\"$K129\",\"Value\":\"v\"}]}")" 400
has "129 char key code" "$(body TagResource "{\"ResourceARN\":\"$ARN_RX\",\"Tags\":[{\"Key\":\"$K129\",\"Value\":\"v\"}]}")" 'WAFInvalidParameterException'
body TagResource "{\"ResourceARN\":\"$ARN_RG\",\"Tags\":[{\"Key\":\"one-more\",\"Value\":\"v\"}]}" > /dev/null
chk "ghost arn 400" "$(code ListTagsForResource '{"ResourceARN":"arn:aws:wafv2:us-east-1:000000000000:regional/webacl/ghost/00000000-0000-0000-0000-000000000000"}')" 400
has "ghost arn code" "$(body ListTagsForResource '{"ResourceARN":"arn:aws:wafv2:us-east-1:000000000000:regional/webacl/ghost/00000000-0000-0000-0000-000000000000"}')" 'WAFNonexistentItemException'

echo "== AC-6 delete =="
chk "delete rule group ok" "$(code DeleteRuleGroup "{\"Name\":\"rg\",\"Scope\":\"REGIONAL\",\"Id\":\"$RGID\",\"LockToken\":\"$RGLOCK\"}")" 200
chk "rule group gone" "$(code GetRuleGroup "{\"Name\":\"rg\",\"Scope\":\"REGIONAL\",\"Id\":\"$RGID\"}")" 400
has "rule group gone code" "$(body GetRuleGroup "{\"Name\":\"rg\",\"Scope\":\"REGIONAL\",\"Id\":\"$RGID\"}")" 'WAFNonexistentItemException'
chk "delete acl ok" "$(code DeleteWebACL "{\"Name\":\"prod-acl\",\"Scope\":\"REGIONAL\",\"Id\":\"$ID\",\"LockToken\":\"$LOCK2\"}")" 200
has "deleted acl gone" "$(body GetWebACL "{\"Name\":\"prod-acl\",\"Scope\":\"REGIONAL\",\"Id\":\"$ID\"}")" 'WAFNonexistentItemException'

echo "== unknown action =="
chk "unknown action 400" "$(code Nope '{}')" 400
has "unknown action code" "$(body Nope '{}')" 'WAFInvalidOperationException'

echo
echo "TOTAL pass=$ok fail=$bad"
