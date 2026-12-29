// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <initializer_list>
#include <atomic>
#include <functional>
#include <memory>
#include <memory_resource>
#include <optional>
#include <result>
#include <string_view>

#include "address_claim.h"
#include "arp.h"
#include "completion_signals.h"
#include "control_block.h"
#include "control_block_sender.h"
#include "control_block_table.h"
#include "dhcp.h"
#include "dhcpv6.h"
#include "dns.h"
#include "dns_lookup.h"
#include "ethernet.h"
#include "frame_classifier.h"
#include "frame_dispatcher.h"
#include "icmp.h"
#include "icmp_echo.h"
#include "interface_configuration.h"
#include "ip_address.h"
#include "ip_datagram.h"
#include "ip_endpoints.h"
#include "ip_output.h"
#include "ip_packet.h"
#include "ipv4.h"
#include "ipv4_address.h"
#include "ipv4_link.h"
#include "ipv6_addresses.h"
#include "ipv6_configuration.h"
#include "ipv6_interface.h"
#include "ipv6_link.h"
#include "ip_reassembly.h"
#include "link_device.h"
#include "mld_messages.h"
#include "mld_reporter.h"
#include "neighbour_messages.h"
#include "network_interface.h"
#include "network_stack_limits.h"
#include "router_list.h"
#include "secure_random.h"
#include "stack_counters.h"
#include "stack_key.h"
#include "stack_owners.h"
#include "stack_platform.h"
#include "stack_state.h"
#include "stack_time.h"
#include "tcp_buffer_storage.h"
#include "tcp_connection_block.h"
#include "tcp_isn_generator.h"
#include "tcp_time_wait_table.h"
#include "udp.h"
#include "udp_socket_block.h"

namespace minimaltcpip
{
	//  The stack over the configured interfaces: Ethernet, ICMP echo, UDP, TCP and a DNS resolver; for IPv4, ARP and a
	//      DHCP client per interface; and for IPv6, Neighbour Discovery, addresses made from what routers advertise, and
	//      multicast listener reports.  DNS is over IPv4 alone so far.  Any task may call it, or an owner it gave
	//      out: each call that needs the stack's lock takes it from the stack_platform, and none is ever made holding it.
	//      One task, the network task, calls run_once() in a loop.  The time is the platform's clock, read under the lock.
	//
	//      frame_classifier decides what to do with a frame, and execute() does it.  A packet for a control block (an
	//      echo, a lookup, a socket, a TCP connection or listener, or an interface's DHCP client) reaches it through
	//      frame_dispatcher.  The control block returns what it did as a step, which the stack counts and, if something
	//      completed, signals to its owner.  Everything the stack sends goes out through ip_output.
	//
	//      A link that has come up again may be on another network, so its addresses go out of use until they have been
	//      checked again.  Every call that can send with one notices that first, so the order of calls doesn't matter.
	//
	//      It holds its tables and queues inline, some 90 KB with the default limits, and its TCP connections' buffers in
	//      an allocation of their own.  create() allocates both at once, and is the only way to make one, so none can be
	//      on a task stack or without a key.

#ifdef INCLUDE_TEST_HELPERS
	class network_stack_test_access;
#endif

	class interface_group;

	class network_stack final : private send_failure_listener
	{
	private:
		//  Constants

		static constexpr uint32_t        MAX_ECHOES = network_stack_limits::MAX_ECHOES;
		static constexpr uint32_t        MAX_UDP_SOCKETS = network_stack_limits::MAX_UDP_SOCKETS;
		static constexpr uint16_t        FIRST_EPHEMERAL_PORT = network_stack_limits::FIRST_EPHEMERAL_PORT;
		static constexpr uint32_t        MAX_LOOKUPS = network_stack_limits::MAX_LOOKUPS;
		static constexpr uint32_t        EPHEMERAL_PORTS = 65536 - FIRST_EPHEMERAL_PORT;
		static constexpr uint32_t        MAX_TCP_CONNECTIONS = network_stack_limits::MAX_TCP_CONNECTIONS;
		static constexpr uint32_t        MAX_TCP_LISTENERS = network_stack_limits::MAX_TCP_LISTENERS;

		static_assert((65536 % MAX_ECHOES) == 0, "an echo's slot must survive its identifier wrapping");

		//  Private classes and structs

		//  What the stack keeps for the link at the same index.

		struct binding_record
		{
			interface_configuration        requested_;			   //  static, in use once claim_ has checked it
			address_claim                  claim_;
			dhcp_client                    dhcp_;
			uint32_t                       link_ups_ = 0;		   //  the interface's count when IPv4 last saw it
			uint32_t                       generation_ = 0;		   //  advances each time an interface is attached or detached
			minstd::optional<stack_time>   release_by_;			   //  while a release waits for ARP

			ipv6_settings                  ipv6_;				   //  the secret always there once it is on
			mld_reporter                   reporter_;
			dhcpv6_client                  dhcpv6_;				   //  runs while IPv6 follows routers
			uint32_t                       ipv6_link_ups_ = 0;	   //  IPv6's own, so starting one family can't hide a link-up from the other
		};

		using route_result = ip_route_result;
		using send_result_code = control_block_sender::send_result_code;
		using index_result = minstd::value_result<minstd::simple_success_or_failure, uint32_t>;
		using binding_index_result = minstd::value_result<minimaltcpip::interface_result_code, uint32_t>;

		//  Who a connection answers to.  Only an OWNER hears of what it does.

		enum class tcp_keeper : uint32_t
		{
			OWNER = 0,
			LISTENER,				//  listener_, until accept() hands it out
			CLOSING,				//  its owner closed it: the timers send the FIN
			RESETTING,				//  its listener closed before handing it out: the timers reset it
			STACK,					//  the stack finishes the close alone
		};

		struct tcp_connection_record
		{
			tcp_connection_record( uint32_t                           link,
                                   const tcp_connection_setup&        setup,
                                   tcp_buffer_regions                 buffers ) noexcept
				: link_(link),
				  block_(setup, buffers)
			{
			}

			uint32_t                       link_;				   //  the one it stays on
			tcp_connection_block           block_;
			tcp_keeper                     keeper_ = tcp_keeper::OWNER;
			control_block_id               listener_;
			uint64_t                       order_ = 0;			   //  of opening, then of finishing its handshake
			bool                           established_ = false;   //  its handshake finished
			stack_time                     give_up_at_ = NO_DEADLINE;	//  kept by the STACK in FIN-WAIT-2
		};

		struct tcp_listener_record
		{
			tcp_port                       port_;
			bool                           no_delay_ = false;	   //  for the connections it accepts
		};

		//  A listener's connections whose handshake has finished, which accept() hasn't handed out.

		struct ready_connections
		{
			minstd::optional<control_block_id>      oldest_;
			uint32_t                                count_ = 0;
		};

		//  What a binding's DHCP client or address claim sends goes out on that binding.

		class binding_sender : public dhcp_sender
		{
		public:
			binding_sender( network_stack&        stack,
                            uint32_t              binding,
                            stack_time            now )
				: stack_(stack),
				  binding_(binding),
				  now_(now)
			{
			}

			void                  send_dhcp( byte_view                    message,
                                             const ipv4_endpoints&        endpoints ) override;

			minstd::simple_result send_arp_probe( ipv4_address        address ) override;

			void                  send_arp_announcement( ipv4_address        address ) override;

		private:
			network_stack&        stack_;
			uint32_t              binding_;
			stack_time            now_;
		};

		//  What a link's IPv6 addresses, router list and listener reports send goes out on that link.

		class ipv6_sender : public ipv6_addresses_sender, public router_list_sender, public mld_reporter_sender
		{
		public:
			ipv6_sender( ipv6_output&        output,
                         uint32_t            link,
                         stack_time          now )
				: output_(output),
				  link_(link),
				  now_(now)
			{
			}

			minstd::simple_result send_neighbour_solicitation( const neighbour_solicitation&        solicitation,
                                                               const ipv6_address&                  destination ) override;

			void                  send_neighbour_advertisement( const neighbour_advertisement&        advertisement,
                                                                const ipv6_address&                   destination ) override;

			minstd::simple_result send_router_solicitation() override;

			minstd::simple_result send_listener_report( const ip_datagram&        report ) override;

		private:
			ipv6_output&          output_;
			uint32_t              link_;
			stack_time            now_;
		};

		//  What a link's DHCPv6 client sends goes from its link-local address to the servers' group.

		class dhcpv6_link_sender : public dhcpv6_sender
		{
		public:
			dhcpv6_link_sender( network_stack&        stack,
                                uint32_t              link )
				: stack_(stack),
				  link_(link)
			{
			}

			minstd::simple_result send_dhcpv6( byte_view        message ) override;

		private:
			network_stack&        stack_;
			uint32_t              link_;
		};

		//  What a control block sends with.  It hears of a datagram that is held for its next hop and then dropped.

		class owner_sender : public control_block_sender
		{
		public:
			owner_sender( network_stack&          stack,
                          control_block_id        owner,
                          stack_time              now )
				: stack_(stack),
				  owner_(owner),
				  now_(now)
			{
			}

			send_result send_udp( udp_port                   source_port,
                                  const udp_endpoint&        destination,
                                  byte_view                  payload ) override;

			send_result send_echo_request( const ip_address&              destination,
                                           const icmp_echo_fields&        fields,
                                           size_t                         payload_length ) override;

			send_result send_tcp( const ip_endpoints&            addresses,
                                  const tcp_segment_fields&      fields,
                                  const byte_pieces&             payload ) override;

		private:
			network_stack&          stack_;
			control_block_id        owner_;
			stack_time              now_;
		};

		enum class lock_holder : uint32_t
		{
			NETWORK_TASK,
			OTHER_TASK,				//  letting go rings the network task if the call left it an earlier deadline
		};

		//  Holds the stack's lock until destroyed.  Letting go wakes the tasks waiting on what the calls under it
		//      completed.

		class lock_scope
		{
		public:
			explicit lock_scope( network_stack&        stack,
                                 lock_holder           holder = lock_holder::OTHER_TASK )
				: stack_(stack),
				  holder_(holder)
			{
				stack_.platform_.lock();
			}

			~lock_scope()
			{
				stack_.unlock(holder_);
			}

			lock_scope( const lock_scope& ) = delete;

			lock_scope&           operator=( const lock_scope& ) = delete;

		private:
			network_stack&        stack_;
			lock_holder           holder_;
		};

		//  Interface activity, and a connection written or read without the lock, rings the network task.

		class activity_doorbell : public network_activity_listener
		{
		public:
			explicit activity_doorbell( stack_platform&        platform ) noexcept
				: platform_(platform)
			{
			}

			void                  activity() override
			{
				platform_.ring();
			}

		private:
			stack_platform&       platform_;
		};

		using attached_slot = minstd::optional<minstd::reference_wrapper<network_interface>>;

	public:
		//	Public static constants

		static constexpr uint32_t            MAX_BINDINGS = network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS;
		static constexpr uint32_t            MAX_OWNERS = network_stack_limits::MAX_CONTROL_BLOCKS;

		//  A stack_platform's queues: one per owner's signal_index(), and ANY_QUEUE for wait_any().

		static constexpr uint32_t            ANY_QUEUE = MAX_OWNERS;
		static constexpr uint32_t            WAIT_QUEUES = MAX_OWNERS + 1;

		//  Frames run_once() takes from one interface before the next gets a turn, letting go of the lock after each
		//      LOCKED_FRAMES so other tasks wait behind no more than those.

		static constexpr uint32_t            RECEIVE_BATCH = 32;
		static constexpr uint32_t            LOCKED_FRAMES = 8;

		//  The longest run_once() sleeps, so a wake-up missed costs at most this.

		static constexpr milliseconds        IDLE_WAKE{1000};

		static_assert(RECEIVE_BATCH % LOCKED_FRAMES == 0);
		static_assert(network_stack_limits::MAX_NETWORK_INTERFACES <= 32, "run_once() notes them in a 32-bit set");

		static constexpr milliseconds        HOLD_TIME = held_datagrams::HOLD_TIME;
		static constexpr milliseconds        MAX_RELEASE_WAIT = arp_cache::RETRY_INTERVAL * arp_cache::MAX_REQUESTS;
		static constexpr size_t              MAX_ECHO_PAYLOAD = icmp_message::MAX_ECHO_DATA;		   //  to IPv4; to IPv6, icmpv6::MAX_ECHO_DATA
		static constexpr milliseconds        MAX_ECHO_TIMEOUT = network_stack_limits::MAX_ECHO_TIMEOUT;

		static constexpr size_t        MAX_UDP_PAYLOAD = udp_datagram::MAX_PAYLOAD;		   //  to IPv4; udp_datagram::max_payload() is each family's

		static constexpr milliseconds        ICMP_ERROR_INTERVAL = network_stack_limits::ICMP_ERROR_INTERVAL;

		using counter = stack_counters;

		using configuration = interface_configuration;

		//  What an interface_group's start_echo() sends.  Name the fields, so they can't be swapped: {.sequence_ = 1, .payload_length_ = 56}.

		struct echo_request
		{
			uint16_t        sequence_ = 0;
			size_t          payload_length_ = 0;
		};

		//  How an interface_group's connect_tcp() opens a connection.  Name the fields: {.give_up_after_ = milliseconds(30000)}.

		struct connect_options
		{
			minstd::optional<milliseconds>        give_up_after_;	   //  R2 (MUST-21): a SYN is still sent for 3 minutes
			bool                                  no_delay_ = false;   //  Nagle off (MUST-17)
		};

		//  How an interface_group's listen_tcp() treats the connections it accepts.

		struct listen_options
		{
			bool                                  no_delay_ = false;   //  Nagle off (MUST-17)
		};

		using echo_state = minimaltcpip::echo_state;
		using echo_status = minimaltcpip::echo_status;
		using lookup_state = minimaltcpip::lookup_state;
		using lookup_status = minimaltcpip::lookup_status;

		using address_state = minimaltcpip::address_state;
		using ipv6_state = minimaltcpip::ipv6_state;
		using interface_progress = minimaltcpip::interface_progress;
		using dhcp_status = minimaltcpip::dhcp_status;

		using received_datagram = minimaltcpip::received_datagram;

		enum class create_result_code : uint32_t
		{
			SUCCESS = 0,
			OUT_OF_MEMORY,
			LIMITS_DIFFER,          //  the caller was built with other network_stack_limits than the library
			BAD_BUFFER_SIZES,       //  a send buffer of 0, or a receive buffer under 2 * MAX_TCP_READ, or either past 1 GB
		};

		enum class attach_result_code : uint32_t
		{
			SUCCESS = 0,
			ALREADY_ATTACHED,		//  through another attached_interface: close that first
			TABLE_FULL,				//  network_stack_limits::MAX_NETWORK_INTERFACES are attached
		};

		enum class restore_result_code : uint32_t
		{
			SUCCESS = 0,
			NOT_FRESH,				//  the stack has something open or configured already
			OTHER_LAYOUT,			//  written by a version that keeps its state otherwise, or built with other limits
			OTHER_INTERFACES,		//  not the ones attached here, in the same order
			BAD_STATE,				//  cut short, or it makes no sense
		};

		enum class group_result_code : uint32_t
		{
			SUCCESS = 0,
			TOO_MANY_MEMBERS,		//  past network_stack_limits::MAX_NETWORK_INTERFACES
			DETACHED,				//  a member's attached_interface was closed
		};

		using interface_result_code = minimaltcpip::interface_result_code;
		using start_ipv6_result_code = minimaltcpip::start_ipv6_result_code;
		using configure_result_code = minimaltcpip::configure_result_code;

		enum class start_echo_result_code : uint32_t
		{
			SUCCESS = 0,
			TOO_LONG,				//  past MAX_ECHO_PAYLOAD, or the MTU of the interface it would leave by
			NO_FREE_SLOT,
			BAD_TIMEOUT,			//  not between 1 ms and MAX_ECHO_TIMEOUT
			BAD_DESTINATION,		//  one no host can have, a broadcast, or one of our addresses or networks
			NO_ROUTE,
			AMBIGUOUS_LINK,			//  a link-local address, on a group with several members it could be on
			NOT_SENT,				//  the interface refused it
		};

		enum class start_lookup_result_code : uint32_t
		{
			SUCCESS = 0,
			NO_FREE_SLOT,
		};

		enum class open_udp_result_code : uint32_t
		{
			SUCCESS = 0,
			PORT_IN_USE,
			NO_FREE_SOCKET,
		};

		using send_udp_result_code = minimaltcpip::send_udp_result_code;
		using receive_udp_result_code = minimaltcpip::receive_udp_result_code;

		enum class connect_tcp_result_code : uint32_t
		{
			SUCCESS = 0,
			BAD_PORT,
			BAD_TIMEOUT,			//  give_up_after_ isn't positive
			BAD_LOCAL_ADDRESS,		//  every member is pinned, to an address not in use or of the other family
			BAD_DESTINATION,		//  one no host can have, a broadcast, or one of our addresses or networks (MUST-46)
			NO_ROUTE,
			AMBIGUOUS_LINK,			//  a link-local address, on a group with several members it could be on
			NO_FREE_CONNECTION,
		};

		enum class listen_tcp_result_code : uint32_t
		{
			SUCCESS = 0,
			BAD_PORT,
			PORT_IN_USE,
			NO_FREE_LISTENER,
		};

		using accept_tcp_result_code = minimaltcpip::accept_tcp_result_code;
		using tcp_connection_result_code = minimaltcpip::tcp_connection_result_code;
		using tcp_state = minimaltcpip::tcp_state;
		using tcp_ending = minimaltcpip::tcp_ending;
		using tcp_progress = minimaltcpip::tcp_progress;

		using create_result = minstd::pointer_result<create_result_code, network_stack>;

		using attach_result = minstd::value_result<attach_result_code, attached_interface>;
		using restore_result = minstd::status_result<restore_result_code>;
		using group_result = minstd::value_result<group_result_code, interface_group>;
		using start_echo_result = minstd::value_result<start_echo_result_code, echo>;
		using start_lookup_result = minstd::value_result<start_lookup_result_code, lookup>;
		using open_udp_result = minstd::value_result<open_udp_result_code, udp_socket>;
		using connect_tcp_result = minstd::value_result<connect_tcp_result_code, tcp_connection>;
		using listen_tcp_result = minstd::value_result<listen_tcp_result_code, tcp_listener>;


		//  A stack in memory from 'resource', in two allocations: the stack, and every TCP connection's buffers, of
		//      'tcp_buffers' sizes.  'resource' and 'platform' must outlive the stack, and the stack every reference to
		//      it.  A success always holds one.  Destroying the stack sends nothing: begin_release() an interface first to
		//      give its DHCP lease back.  Each stack needs a key of its own.  Leave 'limits' out: it carries the limits the
		//      caller was built with, to compare with the library's.

		static create_result         create( minstd::pmr::memory_resource&        resource,
                                             const stack_key&                     key,
                                             stack_platform&                      platform,
                                             tcp_buffer_sizes                     tcp_buffers = {},
                                             uint32_t                             limits = network_stack_limits::SIGNATURE );

		//  Every interface, socket, lookup and echo it gave out must be closed first: destroying it with one open is a
		//      contract violation.

		~network_stack();

		network_stack( const network_stack& ) = delete;

		network_stack&               operator=( const network_stack& ) = delete;

		//  Attaches an interface with no address: configure() or start_dhcp() gives it one for IPv4, and start_ipv6() turns
		//      IPv6 on.  run_once() reads it, and its activity rings the network task.

		attach_result                attach( network_interface&        interface );

		//  Of what save() writes.  Raise it with any change to a transfer().

		static constexpr uint32_t    STATE_LAYOUT = 1;

		//  Hands what this stack is doing to another, which may be another version in another process, so that its peers
		//      notice no more than a pause: addresses, leases, TCP connections and listeners.  Whoever has them says what
		//      else was open: echoes, lookups and UDP sockets start again.  What the stack only remembers to be quicker
		//      stays behind, and so do datagrams held or queued, and counts.
		//
		//      The other stack is new, has the same interfaces attached in the same order, whose link_ups() goes on from
		//      what it was, and has the same clock.  This one must do nothing more, or two stacks answer the peers.
		//
		//      Every number that must be hard to guess is made afresh from the new stack's key.

		void                         save( state_sink&        sink );

		//  What was read isn't trusted.  Unless it all makes sense, the stack is as new, and 'owners' gets nothing.

		restore_result               restore( state_source&           source,
                                              restored_owners&        owners );

		//  The network task's loop body: up to RECEIVE_BATCH frames from each attached interface, the timers, then a
		//      sleep until the next is due, an interface has frames, or another task's call needs the stack sooner.
		//      Returns without sleeping while an interface has more frames.

		void                         run_once();

		//  The platform's clock: what a wait's deadline counts from.

		stack_time                   now() const
		{
			return platform_.now();
		}

		//  Every attached interface, in the table's order, those attached later too: where most operations happen.

		interface_group              interfaces();

		//  These members, in this order.  A member detached later is left out.

		group_result                 group( std::initializer_list<group_member>        members );

		//  Advances with every completion, for any owner, so a caller can wait on it for several.

		uint32_t                     completions() const
		{
			return completions_.load(minstd::memory_order_acquire);
		}

		//  Calls ready() until it returns true, sleeping until any owner completes something between tries.  False once
		//      'deadline' passes with ready() never true.  ready() runs without the lock, so it may call anything.

		template <typename Ready>
		bool                         wait_any( stack_time        deadline,
                                               Ready&&           ready )
		{
			return wait_on(ANY_QUEUE, [this]() { return completions(); }, deadline, ready);
		}

		//  An attached interface's progress by its id, needing no lock: one closed reads as detached.  For a task that
		//      waits on an interface another task may close, without holding the owner.

		interface_progress           interface_progress_of( control_block_id        interface ) const noexcept
		{
			return unpacked_interface(signals_.published(signal_index(interface), interface.generation_));
		}

		static minstd::string_view   to_string( create_result_code        code ) noexcept;

		static minstd::string_view   to_string( address_state        state ) noexcept;

		static minstd::string_view   to_string( ipv6_state        state ) noexcept;

		static minstd::string_view   to_string( start_ipv6_result_code        code ) noexcept;

		static minstd::string_view   to_string( attach_result_code        code ) noexcept;

		static minstd::string_view   to_string( restore_result_code        code ) noexcept;

		static minstd::string_view   to_string( group_result_code        code ) noexcept;

		static minstd::string_view   to_string( interface_result_code        code ) noexcept;

		static minstd::string_view   to_string( configure_result_code        code ) noexcept;

		static minstd::string_view   to_string( echo_state        state ) noexcept;

		static minstd::string_view   to_string( lookup_state        state ) noexcept;

		static minstd::string_view   to_string( start_echo_result_code        code ) noexcept;

		static minstd::string_view   to_string( start_lookup_result_code        code ) noexcept;

		static minstd::string_view   to_string( open_udp_result_code        code ) noexcept;

		static minstd::string_view   to_string( send_udp_result_code        code ) noexcept;

		static minstd::string_view   to_string( receive_udp_result_code        code ) noexcept;

		static minstd::string_view   to_string( connect_tcp_result_code        code ) noexcept;

		static minstd::string_view   to_string( listen_tcp_result_code        code ) noexcept;

		static minstd::string_view   to_string( accept_tcp_result_code        code ) noexcept;

		static minstd::string_view   to_string( tcp_connection_result_code        code ) noexcept;

		static minstd::string_view   to_string( tcp_state        state ) noexcept;

		static minstd::string_view   to_string( tcp_ending        ending ) noexcept;

		static minstd::string_view   to_string( counter        which ) noexcept;

		uint64_t                     count( counter        which ) const noexcept
		{
			return statistics_.value(which);
		}

		//  Every counter with its name and description.
		minimaltcpip::tcp_buffer_sizes        buffer_sizes() const noexcept;

		const stack_statistics&      statistics() const noexcept
		{
			return statistics_;
		}

	private:
#ifdef        INCLUDE_TEST_HELPERS
		friend class network_stack_test_access;
#endif

		friend class attached_interface;
		friend class interface_group;
		friend class control_block_owner;
		friend class echo;
		friend class lookup;
		friend class tcp_connection;
		friend class tcp_listener;
		friend class udp_socket;

		//  Private data members

		stack_platform&         platform_;
		activity_doorbell       doorbell_;
		minstd::array<attached_slot, network_stack_limits::MAX_NETWORK_INTERFACES>        interfaces_;
		stack_time              network_task_wake_ = NO_DEADLINE;		//  when the network task next looks; under the lock

		stack_statistics        statistics_;

		ipv4_links                                         links_;
		ipv6_links                                         ipv6_links_;
		ipv6_configurations                                ipv6_configurations_{};		   //  what the links' addresses come to: follow_ipv6() keeps it so
		minstd::array<binding_record, MAX_BINDINGS>        bindings_;
		ip_output                                          output_;

		control_block_table<icmp_echo, control_block_kind::ECHO, MAX_ECHOES>                    echoes_;
		control_block_table<dns_lookup, control_block_kind::LOOKUP, MAX_LOOKUPS>                lookups_;
		control_block_table<udp_socket_block, control_block_kind::UDP_SOCKET, MAX_UDP_SOCKETS>        sockets_;
		tcp_buffer_storage                                                                                          tcp_buffers_;   //  outlives connections_
		control_block_table<tcp_connection_record, control_block_kind::TCP_CONNECTION, MAX_TCP_CONNECTIONS>        connections_;
		control_block_table<tcp_listener_record, control_block_kind::TCP_LISTENER, MAX_TCP_LISTENERS>        listeners_;

		dns_cache               dns_cache_;
		ip_reassembler        reassembler_;
		frame_dispatcher        dispatcher_;

		completion_signals<MAX_OWNERS>                                     signals_;
		minstd::array<group_members, MAX_OWNERS>                          groups_;		   //  by signal_index(), what each owner was opened on

		minstd::atomic<uint32_t>  completions_{0};
		uint32_t          owners_ = 0;		   //  open interfaces, sockets, lookups, echoes, connections and listeners

		minstd::atomic<uint32_t>  tcp_catching_up_{0};		   //  a bit per connection slot, for run_timers(); set without the lock
		stack_time        next_icmp_error_;

		secure_random        dns_random_;				   //  query ids, and ephemeral ports
		secure_random        local_network_random_;
		tcp_isn_generator    isn_;
		uint64_t             tcp_order_ = 0;
		tcp_time_wait_table  time_wait_;

		//  Private methods

		void                         increment( counter        which ) noexcept
		{
			statistics_.increment(which);
		}

		void                         complete( const completion&        done )
		{
			publish_state(done.which_);
			signals_.signal(signal_index(done.which_), done.which_.generation_, done.event_);
			completions_.store(completions_.load(minstd::memory_order_relaxed) + 1, minstd::memory_order_release);
		}

		void                         complete_address_change( uint32_t        index )
		{
			complete({.which_ = binding_id(index), .event_ = completion_event::ADDRESS_CHANGED});
		}

		//  Where a link-local address could be: the members with IPv6 on, up or not, less those pinned to an IPv4 address.

		interface_set                links_of( const group_members&        group ) const;

		//  The way a group sends to 'destination'.

		route_result                 route( const group_members&        group,
                                            const ip_address&           destination,
                                            ip_destinations             allowed ) const;

		//  The way it is given, counted as IP_NO_ROUTE if there is none.

		route_result                 counted( const route_result&        way ) noexcept
		{
			if (!way)
			{
				increment(counter::IP_NO_ROUTE);
			}

			return way;
		}

		//  What an echo, lookup, connection or interface owner reads of its state without the lock; nothing for other kinds.  Before
		//      any signal of the change, so a waiter woken by it sees it.

		void                         publish_state( control_block_id        id );

		static constexpr uint32_t    TCP_ENDING_SHIFT = 4;
		static constexpr uint32_t    INTERFACE_ATTACHED = 1U << 2;

		static constexpr uint32_t    IPV6_STATE_SHIFT = 3;

		static_assert(static_cast<uint32_t>(address_state::CONFLICT) < INTERFACE_ATTACHED);
		static_assert((1U << IPV6_STATE_SHIFT) > INTERFACE_ATTACHED);
		static_assert((static_cast<uint32_t>(ipv6_state::CONFLICT) << IPV6_STATE_SHIFT) <= completion_signals<MAX_OWNERS>::MAX_STATE);

		static_assert(static_cast<uint32_t>(tcp_state::TIME_WAIT) < (1U << TCP_ENDING_SHIFT));
		static_assert((static_cast<uint32_t>(tcp_ending::UNREACHABLE) << TCP_ENDING_SHIFT) <= completion_signals<MAX_OWNERS>::MAX_STATE);
		static_assert(static_cast<uint32_t>(lookup_state::BAD_NAME) <= completion_signals<MAX_OWNERS>::MAX_STATE);
		static_assert(static_cast<uint32_t>(echo_state::TIMED_OUT) <= completion_signals<MAX_OWNERS>::MAX_STATE);
		static_assert(MAX_TCP_CONNECTIONS <= 32, "tcp_catching_up_ has a bit per connection");

		static constexpr uint32_t    packed( const tcp_status&        status ) noexcept
		{
			return static_cast<uint32_t>(status.state_) | (static_cast<uint32_t>(status.ending_) << TCP_ENDING_SHIFT);
		}

		static constexpr uint32_t    packed( address_state        address,
                                             ipv6_state           ipv6 ) noexcept
		{
			return INTERFACE_ATTACHED | static_cast<uint32_t>(address) | (static_cast<uint32_t>(ipv6) << IPV6_STATE_SHIFT);
		}

		static constexpr interface_progress unpacked_interface( uint32_t        state ) noexcept
		{
			return {.attached_ = (state & INTERFACE_ATTACHED) != 0,
			        .address_ = static_cast<address_state>(state & (INTERFACE_ATTACHED - 1)),
			        .ipv6_ = static_cast<ipv6_state>(state >> IPV6_STATE_SHIFT)};
		}

		static constexpr tcp_progress unpacked_progress( uint32_t        state ) noexcept
		{
			return {.state_ = static_cast<tcp_state>(state & ((1U << TCP_ENDING_SHIFT) - 1)),
			        .ending_ = static_cast<tcp_ending>(state >> TCP_ENDING_SHIFT)};
		}

		//  Any task may take another's signals, but only once they were made, so whoever waits on one is woken.

		void                         unlock( lock_holder        holder );

		//  The count is read before ready(), so a completion after ready() looked always moves it.

		template <typename Count, typename Ready>
		bool                         wait_on( uint32_t          queue,
                                              Count&&           count,
                                              stack_time        deadline,
                                              Ready&&           ready )
		{
			constexpr milliseconds LONGEST_WAIT{3600000};

			for (;;)
			{
				const uint32_t seen = count();

				if (ready())
				{
					return true;
				}

				const stack_time now = platform_.now();

				if (now >= deadline)
				{
					return false;
				}

				const milliseconds left = (deadline - now < LONGEST_WAIT) ? milliseconds(deadline - now) : LONGEST_WAIT;
				const auto moved = [&count, seen]() { return count() != seen; };

				platform_.wait(queue, callable_condition<const decltype(moved)>(moved), left);
			}
		}

		//  Under the lock.  False once the interface has nothing more, or isn't attached.

		bool                         receive_one( uint32_t        index );

		attach_result                attach_link( link_device&                interface,
                                                  const attached_slot&        reader );

		//  Under the lock, as the network task.

		void                         receive_frame( link_device&                 interface,
                                                    const ethernet_frame&        frame,
                                                    stack_time                   now );

		//  Timers: ARP and neighbour retries and expiry, held datagrams, address checks, releases, DHCP and DNS retries and
		//      leases, router solicitations, listener reports, TCP retransmissions and TIME-WAIT.  Closing a TCP connection
		//      or listener makes them due at once.

		void                         run_timers( stack_time        now );

		stack_time                   earliest_deadline() const;

		//  Each kind's slots in a range of their own; MAX_OWNERS, which signals nothing, for NONE.

		static constexpr uint32_t    signal_index( control_block_id        id ) noexcept
		{
			switch (id.kind_)
			{
			case control_block_kind::ECHO:
				return id.slot_;
			case control_block_kind::LOOKUP:
				return MAX_ECHOES + id.slot_;
			case control_block_kind::UDP_SOCKET:
				return MAX_ECHOES + MAX_LOOKUPS + id.slot_;
			case control_block_kind::BINDING:
				return MAX_ECHOES + MAX_LOOKUPS + MAX_UDP_SOCKETS + id.slot_;
			case control_block_kind::TCP_CONNECTION:
				return MAX_ECHOES + MAX_LOOKUPS + MAX_UDP_SOCKETS + MAX_BINDINGS + id.slot_;
			case control_block_kind::TCP_LISTENER:
				return MAX_ECHOES + MAX_LOOKUPS + MAX_UDP_SOCKETS + MAX_BINDINGS + MAX_TCP_CONNECTIONS + id.slot_;
			case control_block_kind::NONE:
				break;
			}

			return MAX_OWNERS;
		}

		                             network_stack( const stack_key&             key,
                                                    stack_platform&             platform,
                                                    tcp_buffer_storage&&        tcp_buffers );

		control_block_id             binding_id( uint32_t        binding ) const noexcept
		{
			return {.kind_ = control_block_kind::BINDING, .slot_ = binding, .generation_ = bindings_[binding].generation_};
		}

		index_result                 find( const link_device&        interface ) const;

		//  DETACHED for an id that no longer names an attached interface.

		binding_index_result         find( control_block_id        binding ) const;

		//  Stops what runs on the binding for IPv4 and drops its address, sending nothing; the interface stays attached.
		//      Whether it had an address in use.

		bool                         clear_address( uint32_t        index );

		//  Clears its addresses and detaches the interface.

		void                         forget_binding( uint32_t        index );

		//  Every binding's configuration in use.

		interface_configurations     configurations() const;

		classify_context             context_for( uint32_t        binding ) const;

		bool                         is_valid_source( ipv4_address        source ) const;

		udp_port                     ephemeral_port();

		//  Frees an owner's control block and whatever it holds in the dispatcher.  A datagram still held for its next hop
		//      keeps the id, which no longer names anything.

		void                         close( control_block_id        owner );

		//  network_stack_state.cpp's.  Those that read leave it to the reader to say whether it made sense.


		bool                         is_fresh() const;

		restore_result_code          read_state( state_reader&        archive );

		void                         read_interface( state_reader&        archive,
                                                     uint32_t             index );

		void                         read_listener( state_reader&        archive );

		void                         read_connection( state_reader&        archive );

		void                         write_group( state_writer&               archive,
                                                  const group_members&        group ) const;

		group_members                read_group( state_reader&        archive ) const;

		//  Back to as it was before restore(): what it read has no owners yet.

		void                         forget_everything();

		udp_socket::send_result      send_udp( control_block_id           socket,
                                               const udp_endpoint&        destination,
                                               byte_view                  payload,
                                               stack_time                 now );

		udp_socket::send_result      reply_udp( control_block_id               socket,
                                                const received_datagram&       request,
                                                byte_view                      payload,
                                                stack_time                     now );

		//  Without the lock: what the socket's receiving task calls.

		udp_socket::receive_result   receive_udp( control_block_id        socket ) noexcept;

		udp_socket::error_result     take_udp_error( control_block_id        socket ) noexcept;

		tcp_port                     tcp_ephemeral_port( uint32_t                   link,
                                                        const ip_address&          local,
                                                        const tcp_endpoint&        remote );

		//  A connection in a free slot, its key bound, which has sent nothing yet.  'way' leads to its peer.

		control_block_id             open_connection( const tcp_endpoints&        endpoints,
                                                     const ip_route&             way,
                                                     milliseconds                give_up_after,
                                                     bool                        no_delay,
                                                     stack_time                  now );

		void                         free_connection( control_block_id        connection );

		//  Frees the oldest connection a listener has not finished its handshake with, if there is one.

		bool                         evict_half_open();

		//  A connection that has a key takes what reaches it: one that ends is unbound at once.  An ICMP error reaches it
		//      only if it quotes a segment in flight (RFC 5927 4.1).

		void                         deliver_tcp( control_block_id             connection,
                                                  uint32_t                     binding,
                                                  const classification&        decided,
                                                  stack_time                   now );

		//  Out of the link the connection is on, so a change of route can't change it.

		control_block_sender::send_result send_tcp_by( uint32_t                         link,
                                                      const ip_endpoints&              addresses,
                                                      const tcp_segment_fields&        fields,
                                                      const byte_pieces&               payload,
                                                      control_block_id                 owner,
                                                      stack_time                       now );

		//  Gives every connection on the link the path MTU now in use to its peer, not only the one whose segment was too
		//      big (RFC 1191 6.1).

		void                         path_mtu_fell( uint32_t        link,
                                                    stack_time      now );

		//  RFC 9293 3.10.7.2: a SYN opens a connection, an ACK is answered with a RST, and anything else is dropped.

		void                         listener_input( control_block_id             listener,
                                                     uint32_t                     binding,
                                                     const classification&        decided,
                                                     stack_time                   now );

		//  Counts and completes what a connection did, given its status before.  RECEIVED is queued when the connection
		//      becomes readable or the urgent pointer moves on, whatever the block reported, and SENDABLE when room comes
		//      back.

		void                         apply_tcp_step( control_block_id        connection,
                                                     const tcp_status&       before,
                                                     const step&             taken,
                                                     stack_time              now );

		void                         count_opening( tcp_connection_record&        record,
                                                    const step&                   taken );

		void                         tell_owner( control_block_id              connection,
                                                 tcp_connection_record&        record,
                                                 const tcp_status&             before,
                                                 const step&                   taken );

		void                         offer_window( control_block_id              connection,
                                                   tcp_connection_record&        record,
                                                   stack_time                    now );

		//  Frees one that has ended, or moves it to the TIME-WAIT table.  Data that reaches one whose owner closed it is
		//      lost, so the peer gets a RST (RFC 9293 SHLD-3).

		void                         finish_alone( control_block_id               connection,
                                                   tcp_connection_record&        record,
                                                   stack_time                    now );

		//  Its deadline, or a close or reset that the timers owe it.

		stack_time                   connection_deadline( const tcp_connection_record&        record ) const;

		void                         poll_connection( control_block_id               connection,
                                                      tcp_connection_record&        record,
                                                      stack_time                    now );

		//  A segment for a connection in TIME-WAIT.  False when the table doesn't hold it, or gave up a SYN for a
		//      listener to take.

		bool                         time_wait_input( uint32_t                     binding,
                                                      const classification&        decided,
                                                      stack_time                   now );

		void                         close_connection( control_block_id        connection );

		//  Ends the link's connections from 'address' without a word (RFC 9293 3.10.4 has no peer to tell).

		void                         lose_tcp_address( uint32_t                 link,
                                                       const ip_address&        address );

		//  Without the lock: what the connection's sending and receiving tasks call.

		tcp_connection::send_result  send_tcp_data( control_block_id        connection,
                                                    byte_view               data ) noexcept;

		tcp_connection::receive_result receive_tcp( control_block_id        connection,
                                                    size_t                  most ) noexcept;

		void                         catch_up_later( control_block_id        connection ) noexcept;

		void                         catch_up_tcp( stack_time        now );

		tcp_connection::shutdown_result shutdown_tcp( control_block_id        connection,
                                                      stack_time              now );

		void                         abort_tcp( control_block_id        connection,
                                                stack_time              now );

		tcp_status                   tcp_status_for( control_block_id        connection ) const;

		tcp_connection::error_result take_tcp_error( control_block_id        connection );

		ready_connections            ready_for( control_block_id        listener ) const;

		tcp_listener::accept_result  accept_tcp( control_block_id        listener );

		//  Frees the listener.  The connections it hasn't handed out are reset when the timers next run.

		void                         forget_listener( control_block_id        listener );

		lookup_status                lookup_status_for( control_block_id        which ) const;

		echo_status                  echo_status_for( control_block_id        which ) const;

		attached_interface::configure_result      configure_for( control_block_id                  binding,
                                                             const interface_configuration&    configuration,
                                                             stack_time                        now );

		attached_interface::start_dhcp_result     start_dhcp_for( control_block_id        binding,
                                                              stack_time              now );

		attached_interface::configuration_result  configuration_for( control_block_id        binding ) const;

		attached_interface::address_status_result address_status_for( control_block_id        binding ) const;

		attached_interface::dhcp_status_result    dhcp_status_for( control_block_id        binding ) const;

		attached_interface::neighbours_result     neighbours_for( control_block_id        binding ) const;

		attached_interface::begin_release_result  begin_release_for( control_block_id        binding,
                                                                     stack_time              now );

		attached_interface::start_ipv6_result     start_ipv6_for( control_block_id         binding,
                                                              const ipv6_settings&     settings,
                                                              stack_time               now );

		attached_interface::stop_ipv6_result      stop_ipv6_for( control_block_id        binding );

		attached_interface::ipv6_status_result    ipv6_status_for( control_block_id        binding ) const;

		attached_interface::ipv6_neighbours_result ipv6_neighbours_for( control_block_id        binding ) const;

		ipv6_state                   ipv6_state_of( uint32_t        index ) const;

		//  As its settings say, from nothing.  It must be off.

		void                         begin_ipv6( uint32_t        index,
                                                 stack_time      now );

		//  Forgets everything IPv6 has on the link, sending nothing.  Whether it was on.

		bool                         clear_ipv6( uint32_t        index );

		//  The link came up again, perhaps on another network: it starts again as it did.

		void                         recheck_ipv6( uint32_t        index,
                                                   stack_time      now );

		//  Its addresses from now on.  What TCP connections had one that is gone end with it.

		void                         use_ipv6( uint32_t                         index,
                                               const ipv6_configuration&        latest );

		//  After any call that can change the link's addresses: tells the classifier, TCP, the listener reports and the
		//      interface's owner.

		void                         follow_ipv6( uint32_t        index,
                                                  stack_time      now );

		void                         poll_ipv6( uint32_t        index,
                                                stack_time      now );

		//  The DHCPv6 client, started afresh with its port bound, or stopped with it unbound.

		void                         start_dhcpv6( uint32_t        index );

		void                         stop_dhcpv6( uint32_t        index );

		//  Asks the client for as much as the routers' flags say, once the link-local address is usable.

		void                         follow_routers( uint32_t        index,
                                                     stack_time      now );

		//  A lease goes into the link's addresses, the only one from DHCPv6 there.

		void                         apply_dhcpv6( uint32_t                    index,
                                                   dhcpv6_client::event        event,
                                                   stack_time                  now );

		//  Whether a release must wait for ARP: there is a lease, a route to its server over a link that is up, and the
		//      next hop's hardware address isn't known yet.

		bool                         release_waits( uint32_t        binding,
                                                    stack_time      now );

		bool                         release_due( uint32_t        binding,
                                                  stack_time      now );

		//  Sends the RELEASE if the next hop is known, then drops the address and completes RELEASED.

		void                         finish_release( uint32_t        binding,
                                                     stack_time      now );

		//  The server a lookup started now would ask, and what from: a server configured before one learned from DHCP or
		//      a router, IPv4's before IPv6's, and the group's members in order.

		minstd::optional<dns_source> find_dns_source( const group_members&        group ) const;

		minstd::optional<ip_address> dns_server_of( uint32_t        index,
                                                    ip_family       family,
                                                    bool            configured ) const;

		//  Whether a member that is up has an address of the family that isn't link-local, as getaddrinfo()'s
		//      AI_ADDRCONFIG asks, so that IPv6 that reaches only its link adds no AAAA query to every lookup.

		bool                         reaches_past_link( const group_members&        group,
                                                        ip_family                   family ) const;

		//  The one member a lookup's queries leave by: its server's interface, pinned to the address they are sent from.

		static group_members         lookup_member( const dns_source&        source );

		//  visit(index, pin) for each member still attached, in order, 'pin' being the address it is pinned to, if it is.

		template <typename Visit>
		void                         for_each_member( const group_members&        group,
                                                      Visit&&                     visit ) const
		{
			const minstd::optional<ip_address> no_pin;

			for (uint32_t i = 0; i < MAX_BINDINGS; i++)
			{
				if (group.every_)
				{
					visit(i, no_pin);
				}
				else if (const minstd::optional<group_member> &member = group.members_[i])
				{
					if (const binding_index_result index = find(member->interface_))
					{
						visit(*index, member->address_);
					}
				}
			}
		}

		//  Those it receives on, whatever each is pinned to.

		interface_set                interfaces_of( const group_members&        group ) const;

		//  The members that can send to a family as they stand, and whether any was left out for what it is pinned to: an
		//      address of the other family, or one not in use.

		struct resolved_group
		{
			ip_route_candidates                  candidates_;
			bool                                 pin_missed_ = false;
		};

		resolved_group               resolve( const group_members&        group,
                                              ip_family                   family ) const;

		//  What the group's first usable member on the interface is pinned to, if it is.

		minstd::optional<ip_address> pin_on( uint32_t                    index,
                                             const group_members&        group,
                                             ip_family                   family ) const;

		//  In use on the interface.

		bool                         has_address( uint32_t                 index,
                                                  const ip_address&        address ) const noexcept;

		//  Whether a socket, listener or lookup takes what reaches it on the interface: one of its members there is pinned to no
		//      address, or to one in use that this was sent to, or that heard it sent to everyone.

		bool                         admits( control_block_id         owner,
                                             uint32_t                 index,
                                             const ip_address&        asked ) const;

		start_echo_result            start_echo( const group_members&       group,
                                                 const ip_address&          destination,
                                                 const echo_request&        request,
                                                 milliseconds               timeout,
                                                 stack_time                 now );

		start_lookup_result          start_lookup( const group_members&       group,
                                                   minstd::string_view        name,
                                                   stack_time                 now );

		open_udp_result              open_udp( const group_members&        group,
                                               udp_port                    port );

		connect_tcp_result           connect_tcp( const group_members&         group,
                                                  const tcp_endpoint&          remote,
                                                  const connect_options&       options,
                                                  stack_time                   now );

		listen_tcp_result            listen_tcp( const group_members&     group,
                                                 tcp_port                 port,
                                                 const listen_options&    options );

		//  Counts what the classifier decided, and does it.

		void                         execute( uint32_t                     binding,
                                              const classification&        decided,
                                              stack_time                   now );

		void                         send_reply( uint32_t                      binding,
                                                 const immediate_reply&        reply,
                                                 stack_time                    now );

		void                         send_echo_reply( uint32_t                      binding,
                                                      const immediate_reply&        reply,
                                                      stack_time                    now );

		//  Only to a next hop whose hardware address is known, as for an ICMP error.

		void                         send_tcp_reset( uint32_t                      binding,
                                                     const immediate_reply&        reset,
                                                     stack_time                    now );

		void                         observe_arp( uint32_t                 binding,
                                                  const arp_packet&        packet,
                                                  stack_time               now );

		void                         observe_redirect( uint32_t                   binding,
                                                       const ip_packet&           packet,
                                                       const icmp_message&        message,
                                                       stack_time                 now );

		//  An IPv6 redirect included.

		void                         observe_neighbour( uint32_t                       index,
                                                        const neighbour_message&       message,
                                                        stack_time                     now );

		void                         observe_router( uint32_t                         index,
                                                     const router_advertisement&      advertisement,
                                                     stack_time                       now );

		void                         reassemble( uint32_t                  binding,
                                                 const ip_fragment&        fragment,
                                                 stack_time                now );

		void                         dispatch( uint32_t                     binding,
                                               const classification&        decided,
                                               stack_time                   now );

		//  From an ICMP error: the path MTU now in use for the datagram's destination, if the error was PACKET_TOO_BIG.

		minstd::optional<uint32_t>   learn_path_mtu( uint32_t                     binding,
                                                     const classification&        decided,
                                                     stack_time                   now );

		//  Gives a control block what 'decided' found for it: an ICMP error, or what 'input_from' makes of the packet.

		template <typename TABLE, typename INPUT_FROM>

		void                         deliver( TABLE&                       table,
                                              control_block_id             owner,
                                              INPUT_FROM&&                 input_from,
                                              uint32_t                     binding,
                                              const classification&        decided,
                                              stack_time                   now );

		//  Runs each of the table's deadlines that is due.

		template <typename TABLE>

		void                         poll_table( TABLE&            table,
                                                 stack_time        now );

		//  Counts and completes what a control block did.

		void                         apply_step( control_block_id        owner,
                                                 const step&             taken );

		//  As above, for the packet 'decided' is about: a REFUSED step answers it as unclaimed.

		void                         apply_step( control_block_id             owner,
                                                 const step&                  taken,
                                                 uint32_t                     binding,
                                                 const classification&        decided,
                                                 stack_time                   now );

		//  Nobody took it: a datagram is refused, and anything else is dropped.

		void                         unclaimed( uint32_t                     binding,
                                                const classification&        decided,
                                                stack_time                   now );

		using port_result = minstd::value_result<send_udp_result_code, udp_port>;

		//  An open socket's port, unless the datagram is refused before it is routed: CLOSED, BAD_PORT or TOO_LONG.

		port_result                  sending_port( control_block_id           socket,
                                                   const udp_endpoint&        destination,
                                                   byte_view                  payload ) const;

		//  Checked against the MTU first.

		control_block_sender::send_result send_udp_by( const ip_route&                   way,
                                                       const udp_endpoint&               source,
                                                       const udp_endpoint&               destination,
                                                       byte_view                         payload,
                                                       control_block_id                  owner,
                                                       stack_time                        now );

		//  A datagram to the DHCP client's port, on a binding whose client is running.

		step                         deliver_dhcp( uint32_t                binding,
                                                   const udp_input&        input );

		step                         deliver_dhcpv6( uint32_t                binding,
                                                     const udp_input&        input );

		//  Nothing for an owner that is gone, or NO_OWNER.

		void                         on_send_failed( control_block_id        owner,
                                                     send_failure            failure ) override;

		//  What was learned or held under the binding's IPv4 address, which is changing.

		void                         forget_ipv4_state( uint32_t        binding );

		//  The endpoints of the datagram 'quote' begins, if RFC 1122 3.2.2 or RFC 4443 2.4 (e) lets us send its source this error.

		minstd::optional<ip_endpoints> answerable( uint32_t                        binding,
                                                   byte_view                       quote,
                                                   const icmp_error_fields&        error ) const;

		//  Nothing unless it is answerable(), nor when it is rate-limited or the next hop isn't known: a forged source must
		//      not cost an exchange to find one.

		void                         send_icmp_error( uint32_t                        binding,
                                                      byte_view                       quote,
                                                      const icmp_error_fields&        error,
                                                      stack_time                      now );

		void                         apply_dhcp( uint32_t                  binding,
                                                 dhcp_client::event        event );

		void                         apply_claim( uint32_t                    binding,
                                                  address_claim::event        event );

		void                         suspend_address( uint32_t        binding );

		void                         recheck( uint32_t          binding,
                                              stack_time        now );

		//  Rechecks the address of each link that has come up again.  Every public call that can send from an address in
		//      use starts with this.

		void                         recheck_links( stack_time        now );
	};
} // namespace minimaltcpip
