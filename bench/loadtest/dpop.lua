-- For wrk: requests with a DPoP proof, each proof sent once. The arguments are the folder with
-- tokens.txt and proofs.txt, and the number of threads. Thread i of n takes every n-th proof. When
-- they run out, mark the run invalid even if the final response is still in flight.
local instances = tonumber(os.getenv("RS_INSTANCES") or "1")
local basePort = tonumber(os.getenv("RS_BASE_PORT") or "18080")
local workers = {}
local nextThreadId = 0

setup = function(thread)
  if instances > 1 then
    local port = basePort + nextThreadId % instances
    thread.addr = assert(wrk.lookup("127.0.0.1", tostring(port))[1])
  end
  table.insert(workers, thread)
  thread:set("threadId", nextThreadId)
  nextThreadId = nextThreadId + 1
end

init = function(args)
  authenticated, exhausted = 0, 0
  local threadCount = tonumber(args[2])
  tokens, proofs, currentProofIndex = {}, {}, 0
  for line in io.lines(args[1] .. "/tokens.txt") do tokens[#tokens + 1] = "DPoP " .. line end
  local proofIndex = 0
  for line in io.lines(args[1] .. "/proofs.txt") do
    if proofIndex % threadCount == threadId then proofs[#proofs + 1] = line end
    proofIndex = proofIndex + 1
  end
end

request = function()
  if currentProofIndex >= #proofs then exhausted = 1 end
  currentProofIndex = math.min(currentProofIndex + 1, #proofs)
  local tokenIndex, proof = proofs[currentProofIndex]:match("^(%d+) (.+)$")
  return wrk.format("GET", "/me", {
    ["Authorization"] = tokens[tonumber(tokenIndex)],
    ["DPoP"] = proof,
  })
end

response = function(status)
  if status == 200 then authenticated = authenticated + 1 end
end

done = function(_, latency)
  local total, shortage = 0, 0
  for _, worker in ipairs(workers) do
    local count = worker:get("authenticated")
    if count == 0 then shortage = shortage + 1 end
    total = total + count
    shortage = shortage + worker:get("exhausted")
  end
  print(string.format("Authenticated: %d %d %d", total, shortage, latency:percentile(95)))
end
