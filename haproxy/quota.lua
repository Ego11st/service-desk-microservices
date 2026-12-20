-- Bounded sliding-window admission state. There is one shared instance per
-- HAProxy worker. Time advances only on relative scheduler timer expirations.
local Quota = {}
Quota.__index = Quota

Quota.limit = 10
Quota.max_sources = 1024
Quota.tick_ms = 100
-- Admission can happen immediately before the next tick. Retain the slot
-- through 601 complete timer intervals after that tick (60.1 seconds),
-- including a margin for the scheduler's millisecond clock granularity.
Quota.lease_ticks = 602

function Quota.new()
    return setmetatable({tick = 0, sources = {}, source_count = 0}, Quota)
end

function Quota:advance()
    self.tick = self.tick + 1
end

function Quota:admit(source)
    -- A new process starts closed for a full window: restart cannot grant a
    -- second quota while requests admitted by the old process are still recent.
    if self.tick < Quota.lease_ticks or type(source) ~= "string" or source == "" then
        return false
    end

    local leases = self.sources[source]
    if not leases then
        -- Keep a bounded entry per distinct approved IP for the worker lifetime.
        -- Never evict another source's live quota to make room for a new one.
        if self.source_count >= Quota.max_sources then
            return false
        end
        leases = {}
        self.sources[source] = leases
        self.source_count = self.source_count + 1
    end

    -- Expirations are ordered; there can be at most ten entries to remove.
    while leases[1] and leases[1] <= self.tick do
        table.remove(leases, 1)
    end
    if #leases >= Quota.limit then
        return false
    end

    leases[#leases + 1] = self.tick + Quota.lease_ticks
    return true
end

return Quota
