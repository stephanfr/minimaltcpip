// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "network_stack.h"

#include <inplace_vector>
#include <utility>

#include "ipv6.h"
#include "stack_state.h"

namespace minimaltcpip
{
    namespace
    {
        void write_id(state_writer &archive, control_block_id id)
        {
            archive(id.slot_, id.generation_);
        }

        control_block_id read_id(state_reader &archive, control_block_kind kind)
        {
            control_block_id id{.kind_ = kind};

            archive(id.slot_, id.generation_);

            return id;
        }
    } // namespace

    void network_stack::save(state_sink &sink)
    {
        const lock_scope locked(*this);
        state_writer archive(sink);

        run_timers(platform_.now());        //  what is due goes out now: a close, a reset, what was just written

        archive(STATE_LAYOUT, network_stack_limits::SIGNATURE);

        for (uint32_t index = 0; index < MAX_BINDINGS; index++)
        {
            archive(links_[index].bound());

            if (links_[index].bound())
            {
                archive(links_[index].device().address());
            }
        }

        for (uint32_t index = 0; index < MAX_BINDINGS; index++)
        {
            const binding_record &binding = bindings_[index];
            const ipv6_link &ipv6 = ipv6_links_[index];

            if (links_[index].bound())
            {
                archive(binding.requested_, binding.claim_, binding.dhcp_, binding.link_ups_, binding.release_by_, links_[index].config_);
                archive(ipv6.is_on(), binding.ipv6_, binding.dhcpv6_, binding.ipv6_link_ups_, ipv6.addresses_, ipv6.routers_);
            }
        }

        archive(time_wait_, tcp_order_);

        listeners_.for_each([&](control_block_id which, const tcp_listener_record &record)
                            {
                                archive(true);
                                write_id(archive, which);
                                archive(record.port_, record.no_delay_);
                                write_group(archive, groups_[signal_index(which)]);
                            });

        archive(false);

        connections_.for_each([&](control_block_id which, const tcp_connection_record &record)
                              {
                                  archive(true);
                                  write_id(archive, which);
                                  archive(record.link_, record.block_.setup());
                                  archive.enumeration(record.keeper_, tcp_keeper::STACK);
                                  write_id(archive, record.listener_);
                                  archive(record.order_, record.established_, record.give_up_at_, record.block_);
                              });

        archive(false);
    }

    network_stack::restore_result network_stack::restore(state_source &source, restored_owners &owners)
    {
        minstd::inplace_vector<control_block_id, MAX_TCP_LISTENERS> listeners;
        minstd::inplace_vector<control_block_id, MAX_TCP_CONNECTIONS> connections;

        {
            const lock_scope locked(*this);
            state_reader archive(source);

            if (!is_fresh())
            {
                return minstd::unexpected(restore_result_code::NOT_FRESH);
            }

            if (const restore_result_code read = read_state(archive); read != restore_result_code::SUCCESS)
            {
                forget_everything();
                return minstd::unexpected(read);
            }

            listeners_.for_each([&](control_block_id which, const tcp_listener_record &) { listeners.push_back(which); });

            connections_.for_each([&](control_block_id which, const tcp_connection_record &record)
                                  {
                                      if (record.keeper_ == tcp_keeper::OWNER)
                                      {
                                          connections.push_back(which);
                                      }
                                  });
        }

        //  Without the lock, as an owner that isn't kept closes itself.

        const auto give = [&](auto make)
        {
            auto owner = [&]()
            {
                const lock_scope locked(*this);

                return make();
            }();

            owners.take(minstd::move(owner));
        };

        for (const control_block_id which : listeners)
        {
            give([&]() { return tcp_listener(*this, which, listeners_.find(which)->port_); });
        }

        for (const control_block_id which : connections)
        {
            give([&]() { return tcp_connection(*this, which); });
            catch_up_later(which);          //  what the last read held is free now, so there may be a window to offer
        }

        platform_.ring();

        return {};
    }

    bool network_stack::is_fresh() const
    {
        bool fresh = (time_wait_.size() == 0);

        listeners_.for_each([&fresh](control_block_id, const tcp_listener_record &) { fresh = false; });
        connections_.for_each([&fresh](control_block_id, const tcp_connection_record &) { fresh = false; });

        for (uint32_t index = 0; index < MAX_BINDINGS; index++)
        {
            const binding_record &binding = bindings_[index];

            fresh = fresh && !links_[index].has_address() && !ipv6_links_[index].is_on() && (binding.dhcp_.state() == dhcp_client::client_state::STOPPED) &&
                    (binding.claim_.state() == address_claim::claim_state::IDLE);
        }

        return fresh;
    }

    network_stack::restore_result_code network_stack::read_state(state_reader &archive)
    {
        uint32_t layout = 0;
        uint32_t limits = 0;
        bool same_interfaces = true;
        bool another = false;

        archive(layout, limits);

        if (!archive.ok())
        {
            return restore_result_code::BAD_STATE;
        }

        if ((layout != STATE_LAYOUT) || (limits != network_stack_limits::SIGNATURE))
        {
            return restore_result_code::OTHER_LAYOUT;
        }

        for (uint32_t index = 0; index < MAX_BINDINGS; index++)
        {
            bool bound = false;
            mac_address address;

            archive(bound);

            if (bound)
            {
                archive(address);
            }

            same_interfaces = same_interfaces && (bound == links_[index].bound()) && (!bound || (address == links_[index].device().address()));
        }

        if (archive.ok() && !same_interfaces)
        {
            return restore_result_code::OTHER_INTERFACES;
        }

        for (uint32_t index = 0; (index < MAX_BINDINGS) && archive.ok(); index++)
        {
            if (links_[index].bound())
            {
                read_interface(archive, index);
            }
        }

        archive(time_wait_, tcp_order_, another);

        while (another && archive.ok())
        {
            read_listener(archive);
            archive(another);
        }

        archive(another);

        while (another && archive.ok())
        {
            read_connection(archive);
            archive(another);
        }

        return archive.ok() ? restore_result_code::SUCCESS : restore_result_code::BAD_STATE;
    }

    void network_stack::read_interface(state_reader &archive, uint32_t index)
    {
        binding_record &binding = bindings_[index];
        ipv6_link &ipv6 = ipv6_links_[index];
        const mac_address hardware = links_[index].device().address();
        const stack_time now = platform_.now();
        bool ipv6_on = false;

        archive(binding.requested_, binding.claim_, binding.dhcp_, binding.link_ups_, binding.release_by_, links_[index].config_);
        archive(ipv6_on, binding.ipv6_, binding.dhcpv6_, binding.ipv6_link_ups_, ipv6.addresses_, ipv6.routers_);
        archive.require(!ipv6_on || binding.ipv6_.identifier_secret_);

        if (!archive.ok())
        {
            return;
        }

        binding.claim_.reseed(local_network_random_());

        if (binding.dhcp_.state() != dhcp_client::client_state::STOPPED)
        {
            binding.dhcp_.resume(local_network_random_.fork(hardware));
            (void)dispatcher_.bind(dispatch_key::for_udp(DHCP_CLIENT_PORT, interface_set::only(index)), binding_id(index));     //  can't fail: it is fresh
        }

        if (ipv6_on)
        {
            ipv6.device_ = links_[index].device_;
            ipv6.addresses_.resume({.hardware_ = hardware, .secret_ = *binding.ipv6_.identifier_secret_, .seed_ = local_network_random_()});
            ipv6.routers_.reseed(local_network_random_());
            output_.ipv6().start_link(index, local_network_random_());

            //  The groups are reported again, as a switch may not have heard of them since.

            ipv6_configurations_[index] = ipv6.addresses_.configuration();
            binding.reporter_.start(local_network_random_());
            binding.reporter_.follow(ipv6_configurations_[index], ipv6.addresses_.link_local(), now);

            if (binding.ipv6_.autoconfigure_)
            {
                binding.dhcpv6_.resume(local_network_random_.fork(hardware));
                (void)dispatcher_.bind(dispatch_key::for_udp(DHCPV6_CLIENT_PORT, interface_set::only(index)), binding_id(index));     //  can't fail, too
            }
        }

        publish_state(binding_id(index));
    }

    void network_stack::read_listener(state_reader &archive)
    {
        const control_block_id which = read_id(archive, control_block_kind::TCP_LISTENER);
        tcp_listener_record record;

        archive(record.port_, record.no_delay_);

        const group_members group = read_group(archive);

        archive.require(record.port_ != tcp_port());
        archive.require(archive.ok() && listeners_.allocate_as(which, record));

        if (archive.ok())
        {
            groups_[signal_index(which)] = group;
            archive.require(!dispatcher_.in_use(dispatch_key::for_tcp_listener(record.port_, interfaces_of(group))) &&
                            dispatcher_.bind(dispatch_key::for_tcp_listener(record.port_, interfaces_of(group)), which));
        }
    }

    void network_stack::read_connection(state_reader &archive)
    {
        const control_block_id which = read_id(archive, control_block_kind::TCP_CONNECTION);
        uint32_t link = 0;
        tcp_connection_setup setup;

        archive(link, setup);
        archive.require((link < MAX_BINDINGS) && links_[link].bound());
        archive.require(archive.ok() && connections_.allocate_as(which, link, setup, tcp_buffers_.for_slot(which.slot_)));

        if (!archive.ok())
        {
            return;
        }

        tcp_connection_record &record = *connections_.find(which);

        archive.enumeration(record.keeper_, tcp_keeper::STACK);
        record.listener_ = read_id(archive, control_block_kind::TCP_LISTENER);
        archive(record.order_, record.established_, record.give_up_at_, record.block_);

        //  One that is over stays for its owner to close, and no longer has its key.

        const tcp_endpoints endpoints = record.block_.status().endpoints_;
        const bool over = (record.block_.status().state_ == tcp_state::CLOSED);

        archive.require(!over || (record.keeper_ == tcp_keeper::OWNER));
        archive.require((record.keeper_ != tcp_keeper::LISTENER) || listeners_.find(record.listener_));
        archive.require(over || has_address(link, endpoints.local_.ip_address_));
        archive.require(archive.ok() && (over || dispatcher_.bind(dispatch_key::for_tcp(endpoints, interface_set::only(link)), which)));

        if (archive.ok())
        {
            publish_state(which);
        }
    }

    //  A member detached since is left out, as it could never come back.

    void network_stack::write_group(state_writer &archive, const group_members &group) const
    {
        archive(group.every_);

        for (const minstd::optional<group_member> &member : group.members_)
        {
            const binding_index_result index = member ? find(member->interface_) : binding_index_result(minstd::unexpected(interface_result_code::DETACHED));

            archive(index.has_value());

            if (index)
            {
                archive(*index, member->address_);
            }
        }
    }

    group_members network_stack::read_group(state_reader &archive) const
    {
        group_members group;

        archive(group.every_);

        for (minstd::optional<group_member> &member : group.members_)
        {
            bool held = false;
            uint32_t index = 0;
            minstd::optional<ip_address> pin;

            archive(held);

            if (!held)
            {
                continue;
            }

            archive(index, pin);
            archive.require((index < MAX_BINDINGS) && links_[index].bound());

            if (archive.ok())
            {
                group_member read(binding_id(index), ip_address());

                read.address_ = pin;
                member = read;
            }
        }

        return group;
    }

    void network_stack::forget_everything()
    {
        connections_.for_each([this](control_block_id which, const tcp_connection_record &) { free_connection(which); });

        listeners_.for_each([this](control_block_id which, const tcp_listener_record &)
                            {
                                dispatcher_.unbind(which);
                                listeners_.release(which);
                            });

        time_wait_ = tcp_time_wait_table();
        tcp_order_ = 0;

        for (uint32_t index = 0; index < MAX_BINDINGS; index++)
        {
            if (links_[index].bound())
            {
                const uint32_t link_ups = links_[index].device().link_ups();

                (void)clear_address(index);
                stop_dhcpv6(index);
                (void)clear_ipv6(index);
                bindings_[index].link_ups_ = link_ups;
                publish_state(binding_id(index));
            }
        }
    }
} // namespace minimaltcpip
