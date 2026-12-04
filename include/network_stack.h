// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <functional>
#include <memory>
#include <memory_resource>
#include <optional>
#include <result>
#include <string_view>

#include "address_claim.h"
#include "arp.h"
#include "completion_queue.h"
#include "control_block.h"
#include "control_block_sender.h"
#include "control_block_table.h"
#include "dhcp.h"
#include "dns.h"
#include "dns_lookup.h"
#include "ethernet.h"
#include "frame_classifier.h"
#include "frame_dispatcher.h"
#include "icmp.h"
#include "icmp_echo.h"
#include "interface_configuration.h"
#include "ipv4.h"
#include "ipv4_address.h"
#include "ipv4_link.h"
#include "ipv4_output.h"
#include "ipv4_reassembly.h"
#include "network_interface.h"
#include "network_stack_limits.h"
#include "secure_random.h"
#include "stack_counters.h"
#include "stack_key.h"
#include "stack_time.h"
#include "udp.h"
#include "udp_socket.h"

namespace minimaltcpip
{
	//  The IPv4 stack over the configured interfaces: Ethernet, ARP, IPv4, ICMP echo, UDP, a DHCP client per interface
	//      and a DNS resolver.  Single-threaded: the caller serialises every call, and gives the time as a stack_time.
	//
	//      frame_classifier decides what to do with a frame, and execute() does it.  A packet for a control block (an
	//      echo, a lookup, a socket or an interface's DHCP client) reaches it through frame_dispatcher.  The control block
	//      returns what it did as a step, which the stack counts and, if something completed, queues for
	//      take_completion().  Everything the stack sends goes out through ipv4_output.
	//
	//      A link that has come up again may be on another network, so its address, static or leased, goes out of use
	//      until ARP has checked it again.  Every call that can send with it notices that first, so the order of calls
	//      doesn't matter.
	//
	//      It holds its tables and queues inline, some 50 KB.  create() allocates them all at once, and is the only way to
	//      make one, so none can be on a task stack or without a key.

#ifdef INCLUDE_TEST_HELPERS
	class network_stack_test_access;
#endif

	class network_stack final : private send_failure_listener
	{
	private:
		//  Constants

		static constexpr uint32_t        MAX_ECHOES = network_stack_limits::MAX_ECHOES;
		static constexpr uint32_t        MAX_UDP_SOCKETS = network_stack_limits::MAX_UDP_SOCKETS;
		static constexpr uint16_t        FIRST_EPHEMERAL_PORT = network_stack_limits::FIRST_EPHEMERAL_PORT;
		static constexpr uint32_t        MAX_LOOKUPS = network_stack_limits::MAX_LOOKUPS;
		static constexpr uint32_t        EPHEMERAL_PORTS = 65536 - FIRST_EPHEMERAL_PORT;

		static_assert((65536 % MAX_ECHOES) == 0, "an echo's slot must survive its identifier wrapping");

		//  Private classes and structs

		//  What the stack keeps for the link at the same index.

		struct binding_record
		{
			interface_configuration        requested_;			   //  static, in use once claim_ has checked it
			address_claim                  claim_;
			dhcp_client                    dhcp_;
			uint32_t                       link_ups_ = 0;		   //  the interface's count when last seen
			uint32_t                       generation_ = 0;		   //  advances each time an interface is bound or unbound
		};

		using route_result = ipv4_output::route_result;
		using send_result_code = ipv4_output::send_result_code;
		using index_result = minstd::value_result<minstd::simple_success_or_failure, uint32_t>;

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

		//  What a control block sends with.  It hears of a datagram that is held for ARP and then dropped.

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

			send_result send_echo_request( ipv4_address                   destination,
                                           const icmp_echo_fields&        fields,
                                           size_t                         payload_length ) override;

		private:
			network_stack&          stack_;
			control_block_id        owner_;
			stack_time              now_;
		};

	public:
		//	Public static constants

		static constexpr uint32_t            MAX_BINDINGS = network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS;
		static constexpr milliseconds        HOLD_TIME = ipv4_output::HOLD_TIME;
		static constexpr milliseconds        MAX_RELEASE_WAIT = arp_cache::RETRY_INTERVAL * arp_cache::MAX_REQUESTS;
		static constexpr size_t              MAX_ECHO_PAYLOAD = icmp_message::MAX_ECHO_DATA;

		static constexpr size_t        MAX_UDP_PAYLOAD = udp_datagram::MAX_PAYLOAD;

		static constexpr milliseconds        ICMP_ERROR_INTERVAL = network_stack_limits::ICMP_ERROR_INTERVAL;

		using counter = stack_counters;

		//  Names an echo, a lookup or a socket until it is finished or closed.  After that it names nothing, even once
		//      another takes its slot, and so does a default-constructed one.

		template <typename KIND>
		class handle
		{
		public:
			constexpr          handle() noexcept = default;

			bool               operator==( const handle& ) const noexcept = default;

			control_block_id   id() const noexcept
			{
				return {.kind_ = KIND::VALUE, .slot_ = slot_, .generation_ = generation_};
			}

		private:
			friend class network_stack;

			constexpr explicit handle( control_block_id        which ) noexcept
				: slot_(which.slot_), generation_(which.generation_)
			{
			}

			uint32_t        slot_ = 0;
			uint32_t        generation_ = 0;		//  never issued
		};

		struct echo_kind
		{
			static constexpr control_block_kind        VALUE = control_block_kind::ECHO;
		};

		struct lookup_kind
		{
			static constexpr control_block_kind        VALUE = control_block_kind::LOOKUP;
		};

		struct udp_socket_kind
		{
			static constexpr control_block_kind        VALUE = control_block_kind::UDP_SOCKET;
		};

		using echo_handle = handle<echo_kind>;
		using lookup_handle = handle<lookup_kind>;
		using udp_socket_handle = handle<udp_socket_kind>;

		using configuration = interface_configuration;

		//  What start_echo() sends.  Name the fields, so they can't be swapped: {.sequence_ = 1, .payload_length_ = 56}.

		struct echo_request
		{
			uint16_t        sequence_ = 0;
			size_t          payload_length_ = 0;
		};

		using echo_state = minimaltcpip::echo_state;
		using echo_status = minimaltcpip::echo_status;
		using lookup_state = minimaltcpip::lookup_state;
		using lookup_status = minimaltcpip::lookup_status;

		enum class address_state : uint32_t
		{
			NONE = 0,		 //  DHCP has no address to check yet
			CHECKING,		 //  confirming it with ARP, or a lease with a DHCP server: the address isn't used yet
			IN_USE,
			CONFLICT,		 //  another host has the static address: unused until bound again
		};

		struct dhcp_status
		{
			dhcp_client::client_state        state_ = dhcp_client::client_state::STOPPED;
			dhcp_client::lease               lease_;
			dhcp_client::statistics          statistics_;
		};

		using received_datagram = minimaltcpip::received_datagram;
		using udp_error = minimaltcpip::udp_error;

		enum class create_result_code : uint32_t
		{
			SUCCESS = 0,
			OUT_OF_MEMORY,
		};

		enum class start_echo_result_code : uint32_t
		{
			SUCCESS = 0,
			TOO_LONG,
			NO_FREE_SLOT,
		};

		enum class open_udp_result_code : uint32_t
		{
			SUCCESS = 0,
			PORT_IN_USE,
			NO_FREE_SOCKET,
		};

		enum class send_udp_result_code : uint32_t
		{
			SUCCESS = 0,			//  handed to the interface, or held while ARP resolves the next hop
			NO_SOCKET,
			BAD_PORT,
			TOO_LONG,				//  past MAX_UDP_PAYLOAD, or the MTU of the interface it would leave by
			BAD_DESTINATION,		//  one no host can have, other than a broadcast, or one of our addresses or networks
			NO_ROUTE,
			NOT_SENT,				//  the interface refused it
		};

		using receive_udp_result_code = minimaltcpip::receive_udp_result_code;

		//  Each fails only for an interface that isn't bound.

		using configuration_result = minstd::value_result<minstd::simple_success_or_failure, configuration>;
		using address_status_result = minstd::value_result<minstd::simple_success_or_failure, address_state>;
		using dhcp_status_result = minstd::value_result<minstd::simple_success_or_failure, dhcp_status>;

		using interface_result = minstd::reference_result<minstd::simple_success_or_failure, network_interface>;
		using neighbours_result = minstd::reference_result<minstd::simple_success_or_failure, const arp_cache>;

		using create_result = minstd::pointer_result<create_result_code, network_stack>;

		using start_echo_result = minstd::value_result<start_echo_result_code, echo_handle>;
		using start_lookup_result = minstd::value_result<minstd::simple_success_or_failure, lookup_handle>;		   //  every slot in use
		using open_udp_result = minstd::value_result<open_udp_result_code, udp_socket_handle>;
		using send_udp_result = minstd::status_result<send_udp_result_code>;
		using receive_udp_result = udp_socket::receive_result;
		using udp_error_result = udp_socket::error_result;

		using take_completion_result_code = completion_queue<network_stack_limits::COMPLETION_CAPACITY>::take_result_code;
		using take_completion_result = completion_queue<network_stack_limits::COMPLETION_CAPACITY>::take_result;

		//  A stack in memory from 'resource', its only allocation.  'resource' must outlive the stack, and the stack every
		//      reference to it.  A success always holds one.  Destroying the stack sends nothing: unbind() an interface
		//      first to release its DHCP lease.  Each stack needs a key of its own.

		static create_result         create( minstd::pmr::memory_resource&        resource,
                                             const stack_key&                     key );

		network_stack( const network_stack& ) = delete;

		network_stack&               operator=( const network_stack& ) = delete;

		//  Configures an interface, or reconfigures it with an empty ARP cache, stopping any DHCP client on it.  The
		//      address is used only once ARP finds no other host on it (RFC 5227), up to address_claim::MAX_CHECK_TIME
		//      later; address_status() tells when.  False for a full table, an address no host can have or the subnet's
		//      own address or broadcast, a prefix outside 1-32, a gateway that isn't another host on the subnet (any
		//      other host for a /32), or a DNS server that isn't another host.  The stack keeps a reference to the
		//      interface: it must outlive the binding, so unbind() it before destroying it.

		bool                         bind( network_interface&          interface,
                                           const configuration&        configuration,
                                           stack_time                  now );

		//  Binds the interface with no address and starts its DHCP client; the configuration follows the lease.  The
		//      interface must outlive the binding, as for bind().

		bool                         start_dhcp( network_interface&        interface,
                                                 stack_time                now );

		//  Whether unbind() can send its RELEASE now.  False while ARP looks for the next hop to the lease's server: poll()
		//      the stack and ask again, for up to MAX_RELEASE_WAIT.  True when there is nothing to wait for: no lease,
		//      no route to the server, or the link down.

		bool                         prepare_release( network_interface&        interface,
                                                      stack_time                now );

		//  Releases a DHCP lease, then forgets the interface.  A RELEASE is unicast (RFC 2131 4.4.4), so with the next
		//      hop's hardware address unknown none goes out and the server holds the lease until it expires.

		bool                         unbind( network_interface&        interface,
                                             stack_time                now );

		//  An interface whose address is still being checked, or taken by another host, or whose DHCP client has no
		//      lease yet, is bound with an unspecified address.

		configuration_result         configured( const network_interface&        interface ) const;

		address_status_result        address_status( const network_interface&        interface ) const;

		dhcp_status_result           dhcp( const network_interface&        interface ) const;

		interface_result             bound_interface( uint32_t        index ) const;

		neighbours_result            neighbours( const network_interface&        interface ) const;

		void                         input( network_interface&           interface,
                                            const ethernet_frame&        frame,
                                            stack_time                   now );

		//  Timers: ARP retries and expiry, held datagrams, address checks, DHCP and DNS retries and leases.

		void                         poll( stack_time        now );

		stack_time                   next_deadline() const;

		//  Sends an echo request.  Its slot keeps the outcome until finish_echo(), which every started echo needs: there
		//      are only MAX_ECHOES slots.

		start_echo_result            start_echo( ipv4_address               destination,
                                                 const echo_request&        request,
                                                 stack_time                 now );

		//  An echo that went out is WAITING until a reply or an error comes back, however long that takes: the stack
		//      never times one out, so the caller does, with finish_echo().  FREE for a handle that names nothing.

		echo_status                  echo( echo_handle        which ) const;

		void                         finish_echo( echo_handle        which );

		//  Resolves a name with the DNS server of the first interface that is up and has one, or from what that server
		//      answered before, unless the interface's address or network may have changed since.  localhost, and any name
		//      under it, is always 127.0.0.1, which nothing can be sent to.  A lookup that localhost, the cache, a bad name
		//      or having no server settles is done at once.  Unlike an echo, one sent to a server ends by
		//      itself, TIMED_OUT after dns_lookup::ATTEMPTS queries.  Like an echo, it holds its slot until finish_lookup(), and
		//      lookup() of a handle that names nothing is FREE.

		start_lookup_result          start_lookup( minstd::string_view        name,
                                                   stack_time                 now );

		lookup_status                lookup( lookup_handle        which ) const;

		void                         finish_lookup( lookup_handle        which );

		//  UDP endpoints.  open_udp(udp_port()) takes an ephemeral port.  A socket queues up to udp_socket::QUEUE_DEPTH
		//      datagrams and drops the rest.  A closed socket's handle sends and receives nothing, and its port is 0.

		open_udp_result              open_udp( udp_port        port );

		void                         close_udp( udp_socket_handle        socket );

		udp_port                     socket_port( udp_socket_handle        socket ) const;

		//  SUCCESS once the datagram is handed to the interface, or held while ARP resolves the next hop; holding it can
		//      drop one this socket sent earlier to the same hop.  NOT_SENT when the interface refused it.

		send_udp_result              send_udp( udp_socket_handle          socket,
                                               const udp_endpoint&        destination,
                                               byte_view                  payload,
                                               stack_time                 now );

		//  The oldest datagram.  A read that leaves some behind reports RECEIVED again, so one read per RECEIVED reads
		//      them all.

		receive_udp_result           receive_udp( udp_socket_handle        socket );

		//  The latest ICMP error about what the socket sent, once.  EMPTY when there is none.

		udp_error_result             take_udp_error( udp_socket_handle        socket );

		//  What changed since the last call, oldest first.  OVERFLOWED: some were lost, so re-check everything.

		take_completion_result       take_completion();

		//  Advances with every completion, even one the queue had no room for, so a caller can wait on it without taking
		//      any.

		uint32_t                     completions() const
		{
			return __atomic_load_n(&completions_, __ATOMIC_ACQUIRE);
		}

		static minstd::string_view   to_string( create_result_code        code ) noexcept;

		static minstd::string_view   to_string( address_state        state ) noexcept;

		static minstd::string_view   to_string( echo_state        state ) noexcept;

		static minstd::string_view   to_string( lookup_state        state ) noexcept;

		static minstd::string_view   to_string( start_echo_result_code        code ) noexcept;

		static minstd::string_view   to_string( open_udp_result_code        code ) noexcept;

		static minstd::string_view   to_string( send_udp_result_code        code ) noexcept;

		static minstd::string_view   to_string( receive_udp_result_code        code ) noexcept;

		static minstd::string_view   to_string( counter        which ) noexcept;

		uint64_t                     count( counter        which ) const noexcept
		{
			return statistics_.value(which);
		}

		//  Every counter with its name and description.
		const stack_statistics&      statistics() const noexcept
		{
			return statistics_;
		}

	private:
#ifdef        INCLUDE_TEST_HELPERS
		friend class network_stack_test_access;
#endif

		//  Private data members

		stack_statistics        statistics_;

		ipv4_links                                         links_;
		minstd::array<binding_record, MAX_BINDINGS>        bindings_;
		ipv4_output                                        output_;

		control_block_table<icmp_echo, control_block_kind::ECHO, MAX_ECHOES>                    echoes_;
		control_block_table<dns_lookup, control_block_kind::LOOKUP, MAX_LOOKUPS>                lookups_;
		control_block_table<udp_socket, control_block_kind::UDP_SOCKET, MAX_UDP_SOCKETS>        sockets_;

		dns_cache               dns_cache_;
		ipv4_reassembler        reassembler_;
		frame_dispatcher        dispatcher_;

		completion_queue<network_stack_limits::COMPLETION_CAPACITY>        completion_queue_;

		uint32_t          completions_ = 0;
		stack_time        next_icmp_error_;

		secure_random        dns_random_;				   //  query ids, and ephemeral ports
		secure_random        local_network_random_;

		//  Private methods

		void                         increment( counter        which ) noexcept
		{
			statistics_.increment(which);
		}

		void                         complete( const completion&        done )
		{
			completion_queue_.push(done);
			__atomic_store_n(&completions_, completions_ + 1, __ATOMIC_RELEASE);
		}

		explicit                     network_stack( const stack_key&        key );

		control_block_id             binding_id( uint32_t        binding ) const noexcept
		{
			return {.kind_ = control_block_kind::BINDING, .slot_ = binding, .generation_ = bindings_[binding].generation_};
		}

		index_result                 find( const network_interface&        interface ) const;

		index_result                 claim( network_interface&        interface );

		//  Every binding's configuration in use.

		interface_configurations     configurations() const;

		classify_context             context_for( uint32_t        binding ) const;

		bool                         is_valid_source( ipv4_address        source ) const;

		udp_port                     ephemeral_port();

		//  Where a lookup started now would get its answer.

		minstd::optional<dns_source> find_dns_source() const;

		//  Counts what the classifier decided, and does it.

		void                         execute( uint32_t                     binding,
                                              const classification&        decided,
                                              stack_time                   now );

		void                         send_reply( uint32_t                      binding,
                                                 const immediate_reply&        reply,
                                                 stack_time                    now );

		void                         observe_arp( uint32_t                 binding,
                                                  const arp_packet&        packet,
                                                  stack_time               now );

		void                         observe_redirect( uint32_t                   binding,
                                                       const ipv4_header&         packet,
                                                       const icmp_message&        message,
                                                       stack_time                 now );

		void                         reassemble( uint32_t                  binding,
                                                 const ipv4_header&        fragment,
                                                 stack_time                now );

		void                         dispatch( uint32_t                     binding,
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

		//  A datagram to the DHCP client's port, on a binding whose client is running.

		step                         deliver_dhcp( uint32_t                binding,
                                                   const udp_input&        input );

		//  Nothing for an owner that is gone, or NO_OWNER.

		void                         on_send_failed( control_block_id        owner,
                                                     send_failure            failure ) override;

		//  What was learned or held under the binding's address, which is changing.

		void                         forget_link_state( uint32_t        binding );

		//  An error about the datagram 'quote' begins, unless RFC 1122 3.2.2 forbids one, it is rate-limited, or the next
		//      hop isn't known: a forged source must not cost an ARP exchange.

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
