// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "frame_dispatcher.h"

namespace minimaltcpip
{
    minstd::string_view frame_dispatcher::to_string(bind_result_code code) noexcept
    {
        switch (code)
        {
            case bind_result_code::SUCCESS:
                return "success";

            case bind_result_code::IN_USE:
                return "in use";

            case bind_result_code::FULL:
                return "full";
        }

        return "unknown";
    }

    frame_dispatcher::bind_result frame_dispatcher::bind( const dispatch_key         &key,
                                                          control_block_id           owner )
    {
        size_t free = ENTRIES;

        for (size_t i = 0; i < ENTRIES; i++)
        {
            const minstd::optional<entry> &existing = entries_[i];

            if (!existing)
            {
                free = (free == ENTRIES) ? i : free;
                continue;
            }

            const bool overlaps = key.interfaces_.intersects(existing->key_.interfaces_);
            const bool over_reserved = !key.interfaces_.is_every() && existing->key_.interfaces_.is_every() &&
                                       (existing->owner_.kind_ == control_block_kind::NONE);

            if (same_local(key, existing->key_) && overlaps && !over_reserved)
            {
                return minstd::unexpected(bind_result_code::IN_USE);
            }
        }

        if (free == ENTRIES)
        {
            return minstd::unexpected(bind_result_code::FULL);
        }

        entries_[free] = entry{.key_ = key, .owner_ = owner};

        return {};
    }

    void frame_dispatcher::unbind(control_block_id owner)
    {
        if (owner.kind_ == control_block_kind::NONE)
        {
            return;
        }

        for (minstd::optional<entry> &bound : entries_)
        {
            if (bound && (bound->owner_ == owner))
            {
                bound.reset();
            }
        }
    }

    void frame_dispatcher::unbind(const dispatch_key &key)
    {
        for (minstd::optional<entry> &bound : entries_)
        {
            if (bound && (bound->key_ == key))
            {
                bound.reset();
            }
        }
    }

    void frame_dispatcher::forget_interface(uint32_t index)
    {
        for (minstd::optional<entry> &bound : entries_)
        {
            if (bound)
            {
                bound->key_.interfaces_ = bound->key_.interfaces_.without(index);
            }
        }
    }

    frame_dispatcher::find_result frame_dispatcher::find(const dispatch_key &key) const
    {
        if (key.connection_)
        {
            for (const minstd::optional<entry> &bound : entries_)
            {
                if (bound && same_local(key, bound->key_) && bound->key_.interfaces_.intersects(key.interfaces_))
                {
                    return bound->owner_;
                }
            }
        }

        const dispatch_key without_connection = {.protocol_ = key.protocol_, .local_ = key.local_, .interfaces_ = key.interfaces_};
        minstd::optional<entry> narrowest;

        for (const minstd::optional<entry> &bound : entries_)
        {
            if (bound && same_local(without_connection, bound->key_) && bound->key_.interfaces_.intersects(key.interfaces_) &&
                (!narrowest || (bound->key_.interfaces_.breadth() < narrowest->key_.interfaces_.breadth())))
            {
                narrowest = bound;
            }
        }

        if (!narrowest)
        {
            return minstd::unexpected(minstd::simple_success_or_failure::FAILURE);
        }

        return narrowest->owner_;
    }

    bool frame_dispatcher::in_use(const dispatch_key &key) const
    {
        for (const minstd::optional<entry> &bound : entries_)
        {
            if (bound && same_local(key, bound->key_) && bound->key_.interfaces_.intersects(key.interfaces_))
            {
                return true;
            }
        }

        return false;
    }

    size_t frame_dispatcher::size() const noexcept
    {
        size_t used = 0;

        for (const minstd::optional<entry> &bound : entries_)
        {
            used += bound ? 1 : 0;
        }

        return used;
    }

    bool frame_dispatcher::same_local(const dispatch_key &first, const dispatch_key &second) noexcept
    {
        return (first.protocol_ == second.protocol_) && (first.local_ == second.local_) &&
               (first.connection_ == second.connection_);
    }
} // namespace minimaltcpip
