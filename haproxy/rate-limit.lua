local Quota = dofile("/usr/local/etc/haproxy/quota.lua")
local selftest = dofile("/usr/local/etc/haproxy/quota-selftest.lua")
selftest(Quota)

local quota = Quota.new()

-- A single relative timer, independent of changes to the system wall clock.
-- The task never tries to catch up missed ticks, so scheduler stalls only
-- prolong leases. With one worker thread the admission action does not yield.
core.register_task(function()
    while true do
        core.msleep(Quota.tick_ms)
        quota:advance()
    end
end)

core.register_action("rate_limit", {"http-req"}, function(txn)
    -- HAProxy's source sample is the TCP peer. Missing permission or failure
    -- to set it leaves the request subject to the following deny rule.
    if quota:admit(txn.sf:src()) then
        txn:set_var("txn.rate_permit", "granted")
    end
end)
