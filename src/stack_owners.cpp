// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "stack_owners.h"

#include "network_stack.h"

namespace minimaltcpip
{
    control_block_owner::control_block_owner(network_stack &stack, control_block_id id) noexcept
        : stack_(stack),
          id_(id),
          signal_index_(network_stack::signal_index(id))
    {
        stack.owners_++;
        stack.publish_state(id);
    }

    control_block_owner::control_block_owner(control_block_owner &&other) noexcept
        : stack_(other.stack_),
          id_(other.id_),
          signal_index_(other.signal_index_)
    {
        other.stack_.reset();
        other.id_ = control_block_id();
    }

    control_block_owner &control_block_owner::operator=(control_block_owner &&other) noexcept
    {
        if (this != &other)
        {
            close();

            stack_ = other.stack_;
            id_ = other.id_;
            signal_index_ = other.signal_index_;

            other.stack_.reset();
            other.id_ = control_block_id();
        }

        return *this;
    }

    control_block_owner::~control_block_owner()
    {
        close();
    }

    void control_block_owner::close()
    {
        if (stack_)
        {
            network_stack &stack = stack_->get();
            const network_stack::lock_scope locked(stack);

            stack.close(id_);

            stack_.reset();
            id_ = control_block_id();
        }
    }

    uint32_t control_block_owner::completions() const noexcept
    {
        return stack_ ? stack_->get().signals_.sequence(signal_index_) : 0;
    }

    completion_events control_block_owner::take_events() noexcept
    {
        return stack_ ? stack_->get().signals_.take_events(signal_index_, id_.generation_) : completion_events();
    }

    uint32_t control_block_owner::published_state() const noexcept
    {
        return stack_ ? stack_->get().signals_.published(signal_index_, id_.generation_) : 0;
    }

    completion_events control_block_owner::wait(stack_time deadline)
    {
        completion_events events;

        (void)wait_until(deadline, [this, &events]()
                         {
                             events = take_events();
                             return !events.empty(); });

        return events;
    }

    bool control_block_owner::wait_until_condition(stack_time deadline, const wait_condition &ready)
    {
        if (!stack_)
        {
            return ready.ready();
        }

        return stack_->get().wait_on(signal_index_, [this]() { return completions(); }, deadline, [&ready]() { return ready.ready(); });
    }

    udp_socket::send_result udp_socket::send(const udp_endpoint &destination, byte_view payload)
    {
        if (!stack_)
        {
            return send_result(minstd::unexpected(send_udp_result_code::CLOSED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().send_udp(id_, destination, payload, stack_->get().now());
    }

    udp_socket::send_result udp_socket::reply(const received_datagram &request, byte_view payload)
    {
        if (!stack_)
        {
            return send_result(minstd::unexpected(send_udp_result_code::CLOSED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().reply_udp(id_, request, payload, stack_->get().now());
    }

    udp_socket::receive_result udp_socket::receive() noexcept
    {
        return stack_ ? stack_->get().receive_udp(id_) : receive_result(minstd::unexpected(receive_udp_result_code::CLOSED));
    }

    udp_socket::error_result udp_socket::take_error() noexcept
    {
        return stack_ ? stack_->get().take_udp_error(id_) : error_result(minstd::unexpected(receive_udp_result_code::CLOSED));
    }

    tcp_connection::send_result tcp_connection::send(byte_view data) noexcept
    {
        return stack_ ? stack_->get().send_tcp_data(id_, data) : send_result(minstd::unexpected(tcp_connection_result_code::CLOSED));
    }

    tcp_connection::receive_result tcp_connection::receive(size_t most) noexcept
    {
        return stack_ ? stack_->get().receive_tcp(id_, most) : receive_result(minstd::unexpected(tcp_connection_result_code::CLOSED));
    }

    tcp_connection::shutdown_result tcp_connection::shutdown()
    {
        if (!stack_)
        {
            return shutdown_result(minstd::unexpected(tcp_connection_result_code::CLOSED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().shutdown_tcp(id_, stack_->get().now());
    }

    void tcp_connection::abort()
    {
        if (stack_)
        {
            const network_stack::lock_scope locked(stack_->get());

            stack_->get().abort_tcp(id_, stack_->get().now());
        }
    }

    tcp_status tcp_connection::status() const
    {
        if (!stack_)
        {
            return tcp_status();
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().tcp_status_for(id_);
    }

    interface_progress attached_interface::progress() const noexcept
    {
        return stack_ ? stack_->get().interface_progress_of(id_) : interface_progress();
    }

    tcp_progress tcp_connection::progress() const noexcept
    {
        return network_stack::unpacked_progress(published_state());
    }

    tcp_connection::error_result tcp_connection::take_error()
    {
        if (!stack_)
        {
            return error_result(minstd::unexpected(tcp_connection_result_code::CLOSED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().take_tcp_error(id_);
    }

    tcp_listener::accept_result tcp_listener::accept()
    {
        if (!stack_)
        {
            return accept_result(minstd::unexpected(accept_tcp_result_code::CLOSED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().accept_tcp(id_);
    }

    lookup_status lookup::status() const
    {
        if (!stack_)
        {
            return lookup_status();
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().lookup_status_for(id_);
    }

    echo_status echo::status() const
    {
        if (!stack_)
        {
            return echo_status();
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().echo_status_for(id_);
    }

    attached_interface::configure_result attached_interface::configure(const interface_configuration &configuration)
    {
        if (!stack_)
        {
            return configure_result(minstd::unexpected(configure_result_code::DETACHED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().configure_for(id_, configuration, stack_->get().now());
    }

    attached_interface::start_dhcp_result attached_interface::start_dhcp()
    {
        if (!stack_)
        {
            return start_dhcp_result(minstd::unexpected(interface_result_code::DETACHED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().start_dhcp_for(id_, stack_->get().now());
    }

    attached_interface::configuration_result attached_interface::configuration() const
    {
        if (!stack_)
        {
            return configuration_result(minstd::unexpected(interface_result_code::DETACHED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().configuration_for(id_);
    }

    attached_interface::address_status_result attached_interface::address_status() const
    {
        if (!stack_)
        {
            return address_status_result(minstd::unexpected(interface_result_code::DETACHED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().address_status_for(id_);
    }

    attached_interface::dhcp_status_result attached_interface::dhcp() const
    {
        if (!stack_)
        {
            return dhcp_status_result(minstd::unexpected(interface_result_code::DETACHED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().dhcp_status_for(id_);
    }

    attached_interface::neighbours_result attached_interface::neighbours() const
    {
        if (!stack_)
        {
            return neighbours_result(minstd::unexpected(interface_result_code::DETACHED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().neighbours_for(id_);
    }

    attached_interface::begin_release_result attached_interface::begin_release()
    {
        if (!stack_)
        {
            return begin_release_result(minstd::unexpected(interface_result_code::DETACHED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().begin_release_for(id_, stack_->get().now());
    }

    attached_interface::start_ipv6_result attached_interface::start_ipv6(const ipv6_settings &settings)
    {
        if (!stack_)
        {
            return start_ipv6_result(minstd::unexpected(start_ipv6_result_code::DETACHED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().start_ipv6_for(id_, settings, stack_->get().now());
    }

    attached_interface::stop_ipv6_result attached_interface::stop_ipv6()
    {
        if (!stack_)
        {
            return stop_ipv6_result(minstd::unexpected(interface_result_code::DETACHED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().stop_ipv6_for(id_);
    }

    attached_interface::ipv6_status_result attached_interface::ipv6() const
    {
        if (!stack_)
        {
            return ipv6_status_result(minstd::unexpected(interface_result_code::DETACHED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().ipv6_status_for(id_);
    }

    attached_interface::ipv6_neighbours_result attached_interface::ipv6_neighbours() const
    {
        if (!stack_)
        {
            return ipv6_neighbours_result(minstd::unexpected(interface_result_code::DETACHED));
        }

        const network_stack::lock_scope locked(stack_->get());

        return stack_->get().ipv6_neighbours_for(id_);
    }
} // namespace minimaltcpip
