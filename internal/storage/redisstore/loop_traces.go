package redisstore

import (
	"context"

	"github.com/redis/go-redis/v9"
)

// RedisLoopTraces shares loop history across replicas.
type RedisLoopTraces struct {
	Client *redis.Client
}

var traceScript = redis.NewScript(`
local raw=redis.call('GET',KEYS[1])
local calls={}
if raw then calls=cjson.decode(raw) end
if ARGV[1]=='record' then
 if ARGV[3]=='success' then calls={} else table.insert(calls,ARGV[2]) end
 while #calls>32 do table.remove(calls,1) end
 redis.call('SET',KEYS[1],cjson.encode(calls),'EX',900)
 return 0
end
local n=#calls
local count=0
for i=n,1,-1 do if calls[i]~=ARGV[2] then break end count=count+1 end
if count>=tonumber(ARGV[4]) then return 1 end
if n>=4 and calls[n]==calls[n-2] and calls[n-1]==calls[n-3] and calls[n]~=calls[n-1] and ARGV[2]==calls[n-1] then return 1 end
return 0
`)

func (r RedisLoopTraces) Update(ctx context.Context, key, signature, operation, outcome string, limit int) (bool, error) {
	n, err := traceScript.Run(ctx, r.Client, []string{key}, operation, signature, outcome, limit).Int()
	return n == 1, err
}
