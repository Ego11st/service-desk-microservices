-- Deterministic tests of the exact implementation, also run while HAProxy
-- loads its configuration. No sockets, wall clock or test credentials.
return function(Quota)
    local function step(quota, count)
        for _ = 1, count do
            quota:advance()
        end
    end

    local a, b = "192.0.2.1", "192.0.2.2"
    local quota = Quota.new()
    assert(not quota:admit(a), "cold start must be closed")
    step(quota, Quota.lease_ticks - 1)
    assert(not quota:admit(a), "cold start must remain closed before the boundary")
    step(quota, 1)
    for _ = 1, 10 do
        assert(quota:admit(a), "each of ten slots must be available")
    end
    assert(not quota:admit(a), "eleventh request must be blocked")
    assert(quota:admit(b), "independent source must have its own budget")
    assert(not quota:admit(nil), "missing source must fail closed")
    assert(not quota:admit(""), "empty source must fail closed")

    step(quota, 599)
    assert(not quota:admit(a), "quota must hold before 60 seconds")
    step(quota, 1)
    assert(not quota:admit(a), "timer rounding must not release slots at 60 nominal seconds")
    step(quota, 1)
    assert(not quota:admit(a), "guard tick must remain closed")
    step(quota, 1)
    for _ = 1, 10 do
        assert(quota:admit(a), "expired slots must become available")
    end
    assert(not quota:admit(a), "recovered quota must still be bounded")

    -- Staggered leases: passing the first minute cannot replenish all slots.
    local staggered = Quota.new()
    step(staggered, Quota.lease_ticks)
    assert(staggered:admit(a))
    step(staggered, 100)
    for _ = 1, 9 do
        assert(staggered:admit(a))
    end
    step(staggered, Quota.lease_ticks - 100 - 1)
    assert(not staggered:admit(a), "first lease still active")
    step(staggered, 1)
    assert(staggered:admit(a), "only first lease expired")
    assert(not staggered:admit(a), "other nine leases still active")
    step(staggered, 100)
    for _ = 1, 9 do
        assert(staggered:admit(a), "nine older leases must expire")
    end
    assert(not staggered:admit(a), "first renewed lease still active")

    local bounded = Quota.new()
    step(bounded, Quota.lease_ticks)
    for index = 1, Quota.max_sources do
        assert(bounded:admit("source-" .. index))
    end
    assert(not bounded:admit("overflow"), "source capacity must fail closed")
    for _ = 1, 9 do
        assert(bounded:admit("source-1"))
    end
    assert(not bounded:admit("source-1"), "overflow must not evict an active source")

    -- The invariant is independent of request placement within timer ticks.
    -- Check a dense deterministic sequence against an independent 600-tick
    -- window of all prior admissions (including simultaneous requests).
    local dense = Quota.new()
    step(dense, Quota.lease_ticks)
    local admitted = {}
    for tick = 0, 1800 do
        for _ = 1, 1 + (tick % 4) do
            if dense:admit(a) then
                admitted[#admitted + 1] = tick
                local active = 0
                for _, timestamp in ipairs(admitted) do
                    if tick - timestamp <= 600 then
                        active = active + 1
                    end
                end
                assert(active <= 10, "sliding window invariant")
            end
        end
        step(dense, 1)
    end
end
