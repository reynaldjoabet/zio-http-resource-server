-- For wrk: requests with a DPoP proof, each proof sent once. The arguments are the folder with
-- tokens.txt and proofs.txt, and the number of threads. Thread i of n takes every n-th proof. When
-- they run out, the last one is sent again and refused, which shows as "Non-2xx" in the result.
local nextThreadId = 0

setup = function(thread)
  thread:set("threadId", nextThreadId)
  nextThreadId = nextThreadId + 1
end

init = function(args)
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
  currentProofIndex = math.min(currentProofIndex + 1, #proofs)
  local tokenIndex, proof = proofs[currentProofIndex]:match("^(%d+) (.+)$")
  return wrk.format("GET", "/me", {
    ["Authorization"] = tokens[tonumber(tokenIndex)],
    ["DPoP"] = proof,
  })
end
