-- For wrk: requests with a DPoP proof, each proof sent once. The arguments are the folder with
-- tokens.txt and proofs.txt, and the number of threads. Thread i of n takes every n-th proof. When
-- they run out, the last one is sent again and refused, which shows as "Non-2xx" in the result.
local count = 0

setup = function(thread)
  thread:set("id", count)
  count = count + 1
end

init = function(args)
  local threads = tonumber(args[2])
  tokens, proofs, index = {}, {}, 0
  for line in io.lines(args[1] .. "/tokens.txt") do tokens[#tokens + 1] = "DPoP " .. line end
  local n = 0
  for line in io.lines(args[1] .. "/proofs.txt") do
    if n % threads == id then proofs[#proofs + 1] = line end
    n = n + 1
  end
end

request = function()
  index = math.min(index + 1, #proofs)
  local token, proof = proofs[index]:match("^(%d+) (.+)$")
  return wrk.format("GET", "/me", {
    ["Authorization"] = tokens[tonumber(token)],
    ["DPoP"] = proof,
  })
end
