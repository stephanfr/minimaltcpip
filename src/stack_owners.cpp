// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#include "stack_owners.h"

#include "network_stack.h"

namespace minimaltcpip
{
    control_block_owner::control_block_owner(network_stack &stack, control_block_id id) noexcept
        : stack_(stack),
          id_(id)
    {
        stack.owners_++;
    }

    control_block_owner::control_block_owner(control_block_owner &&other) noexcept
        : stack_(other.stack_),
          id_(other.id_)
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
            stack_->get().close(id_);

            stack_.reset();
            id_ = control_block_id();
        }
    }

    udp_socket::send_result udp_socket::send(const udp_endpoint &destination, byte_view payload, stack_time now)
    {
        if (!stack_)
        {
            return minstd::unexpected(send_udp_result_code::CLOSED);
        }

        return stack_->get().send_udp(id_, destination, payload, now);
    }

    udp_socket::send_result udp_socket::reply(const received_datagram &request, byte_view payload, stack_time now)
    {
        if (!stack_)
        {
            return minstd::unexpected(send_udp_result_code::CLOSED);
        }

        return stack_->get().reply_udp(id_, request, payload, now);
    }

    udp_socket::receive_result udp_socket::receive()
    {
        if (!stack_)
        {
            return minstd::unexpected(receive_udp_result_code::CLOSED);
        }

        return stack_->get().receive_udp(id_);
    }

    udp_socket::error_result udp_socket::take_error()
    {
        if (!stack_)
        {
            return minstd::unexpected(receive_udp_result_code::CLOSED);
        }

        return stack_->get().take_udp_error(id_);
    }

    tcp_connection::send_result tcp_connection::send(byte_view data, stack_time now)
    {
        if (!stack_)
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        return stack_->get().send_tcp_data(id_, data, now);
    }

    tcp_connection::receive_result tcp_connection::receive(stack_time now)
    {
        if (!stack_)
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        return stack_->get().receive_tcp(id_, now);
    }

    tcp_connection::shutdown_result tcp_connection::shutdown(stack_time now)
    {
        if (!stack_)
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        return stack_->get().shutdown_tcp(id_, now);
    }

    void tcp_connection::abort(stack_time now)
    {
        if (stack_)
        {
            stack_->get().abort_tcp(id_, now);
        }
    }

    tcp_status tcp_connection::status() const
    {
        if (!stack_)
        {
            return tcp_status();
        }

        return stack_->get().tcp_status_for(id_);
    }

    tcp_connection::error_result tcp_connection::take_error()
    {
        if (!stack_)
        {
            return minstd::unexpected(tcp_connection_result_code::CLOSED);
        }

        return stack_->get().take_tcp_error(id_);
    }

    tcp_listener::accept_result tcp_listener::accept()
    {
        if (!stack_)
        {
            return minstd::unexpected(accept_tcp_result_code::CLOSED);
        }

        return stack_->get().accept_tcp(id_);
    }

    lookup_status lookup::status() const
    {
        if (!stack_)
        {
            return lookup_status();
        }

        return stack_->get().lookup_status_for(id_);
    }

    echo_status echo::status() const
    {
        if (!stack_)
        {
            return echo_status();
        }

        return stack_->get().echo_status_for(id_);
    }

    binding::configuration_result binding::configuration() const
    {
        if (!stack_)
        {
            return minstd::unexpected(binding_result_code::UNBOUND);
        }

        return stack_->get().configuration_for(id_);
    }

    binding::address_status_result binding::address_status() const
    {
        if (!stack_)
        {
            return minstd::unexpected(binding_result_code::UNBOUND);
        }

        return stack_->get().address_status_for(id_);
    }

    binding::dhcp_status_result binding::dhcp() const
    {
        if (!stack_)
        {
            return minstd::unexpected(binding_result_code::UNBOUND);
        }

        return stack_->get().dhcp_status_for(id_);
    }

    binding::neighbours_result binding::neighbours() const
    {
        if (!stack_)
        {
            return minstd::unexpected(binding_result_code::UNBOUND);
        }

        return stack_->get().neighbours_for(id_);
    }

    binding::begin_release_result binding::begin_release(stack_time now)
    {
        if (!stack_)
        {
            return minstd::unexpected(binding_result_code::UNBOUND);
        }

        return stack_->get().begin_release_for(id_, now);
    }
} // namespace minimaltcpip
