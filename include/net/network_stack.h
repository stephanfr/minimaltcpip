// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <functional>
#include <optional>
#include <result>
#include <string_view>

#include "net/address_claim.h"
#include "net/arp.h"
#include "net/completion_queue.h"
#include "net/control_block.h"
#include "net/control_block_sender.h"
#include "net/control_block_table.h"
#include "net/dhcp.h"
#include "net/dns.h"
#include "net/dns_lookup.h"
#include "net/ethernet.h"
#include "net/frame_classifier.h"
#include "net/frame_dispatcher.h"
#include "net/icmp.h"
#include "net/icmp_echo.h"
#include "net/interface_configuration.h"
#include "net/ipv4.h"
#include "net/ipv4_address.h"
#include "net/ipv4_reassembly.h"
#include "net/network_interface.h"
#include "net/network_stack_limits.h"
#include "net/ring_queue.h"
#include "net/route_cache.h"
#include "net/stack_counters.h"
#include "net/udp.h"

//  The IPv4 stack over the configured interfaces: Ethernet, ARP, IPv4, ICMP echo, UDP, a DHCP client per interface
//      and a DNS resolver.  Single-threaded: the caller serialises every call, and gives the time in milliseconds on
//      a monotonic clock.  The kernel's network task drives it (net/network.h); host tests drive it directly.
//
//      It holds its tables and queues inline, some 50 KB: give it static storage, never a task stack.

#ifdef INCLUDE_TEST_HELPERS
class network_stack_test_access;
#endif

class network_stack
{
public:
	//	Public static constants

	static constexpr uint32_t        MAX_BINDINGS = network_stack_limits::MAX_NETWORK_INTERFACE_BINDINGS;
	static constexpr uint64_t        HOLD_MS = arp_cache::RETRY_MS * (arp_cache::MAX_REQUESTS + 1);
	static constexpr uint64_t        MAX_RELEASE_WAIT_MS = arp_cache::RETRY_MS * arp_cache::MAX_REQUESTS;
	static constexpr size_t          MAX_ECHO_PAYLOAD = icmp_message::MAX_ECHO_DATA;
	static constexpr uint64_t        NO_DEADLINE = arp_cache::NO_DEADLINE;

	static constexpr size_t          MAX_UDP_PAYLOAD = udp_datagram::MAX_PAYLOAD;

	static constexpr uint64_t        ICMP_ERROR_INTERVAL_MS = network_stack_limits::ICMP_ERROR_INTERVAL_MS;

	using counter = stack_counters;

	//  Names an echo, a lookup or a socket until it is finished or closed.  After that it names nothing, even once
	//      another takes its slot, and so does a default-constructed one.

	template <typename KIND>
	class handle
	{
	public:

		constexpr handle() noexcept = default;

		bool      operator==( const handle& ) const noexcept = default;

		control_block_id      id() const noexcept
		{
			return {.kind_ = KIND::VALUE, .slot_ = slot_, .generation_ = generation_};
		}

	private:
	
		friend class network_stack;

		constexpr handle( uint32_t        slot,
                          uint32_t        generation ) noexcept

			: slot_(slot), generation_(generation)
		{
		}

		constexpr explicit handle( control_block_id        which ) noexcept
			: slot_(which.slot_), generation_(which.generation_)
		{
		}

		uint32_t        slot_ = 0;
		uint32_t        generation_ = 0;		//  never issued
	};

	struct echo_kind
	{
		static constexpr control_block_kind VALUE = control_block_kind::ECHO;
	};

	struct lookup_kind
	{
		static constexpr control_block_kind VALUE = control_block_kind::LOOKUP;
	};

	struct udp_socket_kind
	{
		static constexpr control_block_kind VALUE = control_block_kind::UDP_SOCKET;
	};

	using echo_handle = handle<echo_kind>;
	using lookup_handle = handle<lookup_kind>;
	using udp_socket_handle = handle<udp_socket_kind>;

	using configuration = interface_configuration;

	using echo_state = ::echo_state;
	using echo_status = ::echo_status;
	using lookup_state = ::lookup_state;
	using lookup_status = ::lookup_status;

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

	struct received_datagram
	{
		udp_endpoint                        source_;
		byte_buffer<MAX_UDP_PAYLOAD>        payload_;
	};

	//  An ICMP error about a datagram a socket sent (RFC 1122 4.1.3.3).

	struct udp_error
	{
		udp_endpoint        destination_;		 //  of the datagram it is about
		ipv4_address        reporter_;
		uint8_t             type_ = 0;
		uint8_t             code_ = 0;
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
		BAD_DESTINATION,		//  unspecified, multicast, loopback, or one of our addresses or networks
		NO_ROUTE,
	};

	enum class receive_udp_result_code : uint32_t
	{
		SUCCESS = 0,
		NO_SOCKET,
		EMPTY,
	};

	//  Each fails only for an interface that isn't bound.

	using configuration_result = minstd::value_result<minstd::simple_success_or_failure, configuration>;
	using address_status_result = minstd::value_result<minstd::simple_success_or_failure, address_state>;
	using dhcp_status_result = minstd::value_result<minstd::simple_success_or_failure, dhcp_status>;

	using interface_result = minstd::reference_result<minstd::simple_success_or_failure, network_interface>;
	using neighbours_result = minstd::reference_result<minstd::simple_success_or_failure, const arp_cache>;

	using start_echo_result = minstd::value_result<start_echo_result_code, echo_handle>;
	using start_lookup_result = minstd::value_result<minstd::simple_success_or_failure, lookup_handle>;		   //  every slot in use
	using open_udp_result = minstd::value_result<open_udp_result_code, udp_socket_handle>;
	using send_udp_result = minstd::status_result<send_udp_result_code>;
	using receive_udp_result = minstd::value_result<receive_udp_result_code, received_datagram>;
	using udp_error_result = minstd::value_result<receive_udp_result_code, udp_error>;

	using take_completion_result_code = completion_queue<network_stack_limits::COMPLETION_CAPACITY>::take_result_code;
	using take_completion_result = completion_queue<network_stack_limits::COMPLETION_CAPACITY>::take_result;

	network_stack();

	network_stack( const network_stack& ) = delete;

	network_stack&             operator=( const network_stack& ) = delete;

	//  The DHCP transaction ids, the resolver's query ids and the ephemeral ports come from this.

	void                       seed( uint64_t        seed );

	//  Configures an interface, or reconfigures it with an empty ARP cache, stopping any DHCP client on it.  The
	//      address is used only once ARP finds no other host on it (RFC 5227), up to address_claim::MAX_CHECK_MS
	//      later; address_status() tells when.  False for a full table, an address that is unspecified, broadcast or
	//      multicast, the subnet's own address or broadcast, a prefix outside 1-32, a gateway that isn't a unicast
	//      address on the subnet (any other one for a /32), or a DNS server that isn't unicast.  The stack keeps a
	//      reference to the interface: it must outlive the binding, so unbind() it before destroying it.

	bool                       bind( network_interface&          interface,
                                     const configuration&        configuration,
                                     uint64_t                    now_ms );

	//  Binds the interface with no address and starts its DHCP client; the configuration follows the lease.  The
	//      interface must outlive the binding, as for bind().

	bool                       start_dhcp( network_interface&        interface,
                                           uint64_t                  now_ms );

	//  Whether unbind() can send its RELEASE now.  False while ARP looks for the next hop to the lease's server: poll()
	//      the stack and ask again, for up to MAX_RELEASE_WAIT_MS.  True when there is nothing to wait for: no lease,
	//      no route to the server, or the link down.

	bool                       prepare_release( network_interface&        interface,
                                                uint64_t                  now_ms );

	//  Releases a DHCP lease, then forgets the interface.  A RELEASE is unicast (RFC 2131 4.4.4), so with the next
	//      hop's hardware address unknown none goes out and the server holds the lease until it expires.

	bool                       unbind( network_interface&        interface,
                                       uint64_t                  now_ms );

	//  An interface whose address is still being checked, or taken by another host, or whose DHCP client has no
	//      lease yet, is bound with an unspecified address.

	configuration_result       configured( const network_interface&        interface ) const;

	address_status_result      address_status( const network_interface&        interface ) const;

	dhcp_status_result         dhcp( const network_interface&        interface ) const;

	interface_result           bound_interface( uint32_t        index ) const;

	neighbours_result          neighbours( const network_interface&        interface ) const;

	void                       input( network_interface&           interface,
                                      const ethernet_frame&        frame,
                                      uint64_t                     now_ms );

	//  Timers: ARP retries and expiry, held datagrams, DHCP and DNS retries and leases.  Also notices the link coming
	//      up again: the address in use, static or leased, is then out of use until ARP has checked it again.

	void                       poll( uint64_t        now_ms );

	uint64_t                   next_deadline() const;

	//  Sends an echo request.  Its slot keeps the outcome until finish_echo(), which every started echo needs: there
	//      are only MAX_ECHOES slots.

	start_echo_result          start_echo( ipv4_address        destination,
                                           uint16_t            sequence,
                                           size_t              payload_length,
                                           uint64_t            now_ms );

	//  An echo that went out is WAITING until a reply or an error comes back, however long that takes: the stack
	//      never times one out, so the caller does, with finish_echo().  FREE for a handle that names nothing.

	echo_status                echo( echo_handle        which ) const;

	void                       finish_echo( echo_handle        which );

	//  Resolves a name through the cache, or the DNS server of the first configured interface that has one.  A
	//      lookup the cache or a bad name settles is done at once.  Unlike an echo, one sent to a server ends by
	//      itself, TIMED_OUT after dns_lookup::ATTEMPTS queries.  Like an echo, it holds its slot until finish_lookup(), and
	//      lookup() of a handle that names nothing is FREE.

	start_lookup_result        start_lookup( minstd::string_view        name,
                                             uint64_t                   now_ms );

	lookup_status              lookup( lookup_handle        which ) const;

	void                       finish_lookup( lookup_handle        which );

	//  Kernel UDP endpoints.  open_udp(0) takes an ephemeral port.  A socket queues up to UDP_QUEUE_DEPTH datagrams
	//      and drops the rest.  A closed socket's handle sends and receives nothing, and its port is 0.

	open_udp_result            open_udp( uint16_t        port );

	void                       close_udp( udp_socket_handle        socket );

	uint16_t                   udp_port( udp_socket_handle        socket ) const;

	send_udp_result            send_udp( udp_socket_handle          socket,
                                         const udp_endpoint&        destination,
                                         byte_view                  payload,
                                         uint64_t                   now_ms );

	receive_udp_result         receive_udp( udp_socket_handle        socket );

	//  The latest ICMP error about what the socket sent, once.  EMPTY when there is none.

	udp_error_result           take_udp_error( udp_socket_handle        socket );

	//  What changed since the last call, oldest first.  OVERFLOWED: some were lost, so re-check everything.

	take_completion_result     take_completion();

	//  Advances with every completion, even one the queue had no room for, so a caller can wait on it without taking
	//      any.

	uint32_t                   completions() const
	{
		return __atomic_load_n(&completions_, __ATOMIC_ACQUIRE);
	}

	static minstd::string_view to_string( address_state        state ) noexcept;

	static minstd::string_view to_string( echo_state        state ) noexcept;

	static minstd::string_view to_string( lookup_state        state ) noexcept;

	static minstd::string_view to_string( start_echo_result_code        code ) noexcept;

	static minstd::string_view to_string( open_udp_result_code        code ) noexcept;

	static minstd::string_view to_string( send_udp_result_code        code ) noexcept;

	static minstd::string_view to_string( receive_udp_result_code        code ) noexcept;

	static minstd::string_view to_string( counter        which ) noexcept;

	uint64_t                   count( counter        which ) const noexcept
	{
		return statistics_.value(which);
	}

	//  Every counter with its name and description.
	const stack_statistics     &statistics() const noexcept
	{
		return statistics_;
	}

private:
#ifdef        INCLUDE_TEST_HELPERS
	friend class network_stack_test_access;
#endif

	//  Constants

	static constexpr uint32_t        MAX_ECHOES = network_stack_limits::MAX_ECHOES;
	static constexpr uint32_t        MAX_HELD_FRAMES = network_stack_limits::MAX_HELD_FRAMES;
	static constexpr uint32_t        MAX_UDP_SOCKETS = network_stack_limits::MAX_UDP_SOCKETS;
	static constexpr uint32_t        UDP_QUEUE_DEPTH = network_stack_limits::UDP_QUEUE_DEPTH;
	static constexpr uint16_t        FIRST_EPHEMERAL_PORT = network_stack_limits::FIRST_EPHEMERAL_PORT;
	static constexpr uint32_t        MAX_LOOKUPS = network_stack_limits::MAX_LOOKUPS;
	static constexpr uint32_t        EPHEMERAL_PORTS = 65536 - FIRST_EPHEMERAL_PORT;

	static constexpr control_block_id        NO_OWNER{};		//  of a datagram nobody waits on

	static_assert((65536 % MAX_ECHOES) == 0, "an echo's slot must survive its identifier wrapping");

	//  Private classes and structs

	struct binding_record
	{
		minstd::optional<minstd::reference_wrapper<network_interface>>        interface_;

		configuration        config_;			   //  in use
		configuration        requested_;		   //  static, in use once claim_ has checked it
		address_claim        claim_;
		arp_cache            neighbours_;
		dhcp_client          dhcp_;
		uint32_t             link_ups_ = 0;		   //  the interface's count when last seen
		uint32_t             generation_ = 0;		   //  advances each time an interface is bound or unbound

		bool               bound() const noexcept
		{
			return interface_.has_value();
		}

		network_interface& nic() const noexcept
		{
			return interface_->get();
		}
	};

	//  Waiting for ARP to resolve its next hop.

	struct held_datagram
	{
		bool                 used_ = false;
		uint32_t             binding_ = 0;
		ipv4_address         next_hop_;
		uint64_t             expires_ms_ = 0;
		control_block_id     owner_;
		ipv4_datagram        datagram_;
	};

	struct route_entry
	{
		uint32_t            binding_;
		ipv4_address        next_hop_;
	};

	using route_result = minstd::value_result<minstd::simple_success_or_failure, route_entry>;
	using index_result = minstd::value_result<minstd::simple_success_or_failure, uint32_t>;

	//  The generation advances when the socket is opened and when it is closed, so it matches only the handle issued
	//      for its current use.

	struct udp_socket
	{
		uint32_t        generation_ = 0;
		bool            open_ = false;
		uint16_t        port_ = 0;

		minstd::optional<udp_error>        error_;

		ring_queue<received_datagram, UDP_QUEUE_DEPTH>        queue_;
	};

	//  What a binding's DHCP client or address claim sends goes out on that binding.

	class binding_sender : public dhcp_sender
	{
	public:
		binding_sender( network_stack&        stack,
                        uint32_t              binding,
                        uint64_t              now_ms )
			: stack_(stack),
			  binding_(binding),
			  now_ms_(now_ms)
		{
		}

		void                  send_dhcp( byte_view                    message,
                                         const ipv4_endpoints&        endpoints ) override;

		minstd::simple_result send_arp_probe( ipv4_address        address ) override;

		void                  send_arp_announcement( ipv4_address        address ) override;

	private:
		network_stack&        stack_;
		uint32_t              binding_;
		uint64_t              now_ms_;
	};

	//  What a control block sends with.  It hears of a datagram that is held for ARP and then dropped.

	class owner_sender : public control_block_sender
	{
	public:
		owner_sender( network_stack&          stack,
                      control_block_id        owner,
                      uint64_t                now_ms )
			: stack_(stack),
			  owner_(owner),
			  now_ms_(now_ms)
		{
		}

		send_result send_udp( uint16_t                   source_port,
                              const udp_endpoint&        destination,
                              byte_view                  payload ) override;

		send_result send_echo_request( ipv4_address                   destination,
                                       const icmp_echo_fields&        fields,
                                       size_t                         payload_length ) override;

	private:
		network_stack&          stack_;
		control_block_id        owner_;
		uint64_t                now_ms_;
	};

	//  Private data members

	minstd::array<binding_record, MAX_BINDINGS>          bindings_;
	minstd::array<held_datagram, MAX_HELD_FRAMES>        held_;

	control_block_table<icmp_echo, control_block_kind::ECHO, MAX_ECHOES>            echoes_;
	control_block_table<dns_lookup, control_block_kind::LOOKUP, MAX_LOOKUPS>        lookups_;

	minstd::array<udp_socket, MAX_UDP_SOCKETS>           sockets_;
	dns_cache                                            dns_cache_;
	ipv4_reassembler                                     reassembler_;
	route_cache                                          routes_;
	frame_dispatcher                                     dispatcher_;

	completion_queue<network_stack_limits::COMPLETION_CAPACITY>        completion_queue_;

	uint32_t                                             completions_ = 0;
	uint16_t                                             next_identification_ = 1;
	uint64_t                                             next_icmp_error_ms_ = 0;
	uint64_t                                             random_ = 0x9E3779B97F4A7C15ULL;

	stack_statistics                                     statistics_;

	//  Private methods

	void                       increment( counter        which ) noexcept
	{
		statistics_.increment(which);
	}

	void                       complete( const completion&        done )
	{
		completion_queue_.push(done);
		__atomic_store_n(&completions_, completions_ + 1, __ATOMIC_RELEASE);
	}

	uint64_t                   random();

	static uint32_t            next_generation( uint32_t        generation ) noexcept
	{
		return (generation == UINT32_MAX) ? 1 : generation + 1;
	}

	template <typename KIND, typename SLOT, size_t COUNT>

	static bool                names( handle<KIND>                             issued,
                                      const minstd::array<SLOT, COUNT>&        slots ) noexcept
	{
		return (issued.generation_ != 0) && (issued.slot_ < COUNT) && (slots[issued.slot_].generation_ == issued.generation_);
	}

	control_block_id           binding_id( uint32_t        binding ) const noexcept
	{
		return {.kind_ = control_block_kind::BINDING, .slot_ = binding, .generation_ = bindings_[binding].generation_};
	}

	index_result               find( const network_interface&        interface ) const;

	index_result               claim( network_interface&        interface );

	//  Every binding's configuration in use.
	
	interface_configurations   configurations() const;

	classify_context           context_for( uint32_t        binding ) const;

	bool                       is_valid_source( ipv4_address        source ) const;

	bool                       is_sendable_destination( ipv4_address        destination,
                                                        bool                broadcasts ) const;

	route_result               route( ipv4_address        destination ) const;

	//  The way out of this binding alone, for what belongs to it: a reply, or its DHCP client's unicasts.

	route_result               route_from( uint32_t            binding,
                                           ipv4_address        destination ) const;

	//  The gateway for an off-link destination: the one a redirect named, else the configured one.

	ipv4_address               gateway_for( uint32_t            binding,
                                            ipv4_address        destination ) const;

	bool                       over_mtu( uint32_t        binding,
                                         size_t          datagram_length ) const;

	bool                       is_broadcast_hop( const route_entry&        way ) const;

	bool                       hop_is_known( const route_entry&        way,
                                             uint64_t                  now_ms );

	bool                       port_in_use( uint16_t        port ) const;

	uint16_t                   ephemeral_port();

	//  Counts what the classifier decided, and does it.

	void                       execute( uint32_t                     		binding,
                                        const classification&        		decided,
                                        uint64_t                     		now_ms );

	void                       send_reply( uint32_t                     	binding,
                                           const immediate_reply&       	reply,
                                           uint64_t                     	now_ms );

	void                       observe_arp( uint32_t                 		binding,
                                            const arp_packet&        		packet,
                                            uint64_t                 		now_ms );

	void                       observe_redirect( uint32_t                   binding,
                                                 const ipv4_header&         packet,
                                                 const icmp_message&        message,
                                                 uint64_t                   now_ms );

	void                       reassemble( uint32_t                  		binding,
                                           const ipv4_header&        		fragment,
                                           uint64_t                  		now_ms );

	void                       dispatch( uint32_t                    		binding,
                                         const classification&       		decided,
                                         uint64_t                    		now_ms );

	//  Gives a control block what 'decided' found for it: an ICMP error, or what 'input_from' makes of the packet.

	template <typename TABLE, typename INPUT_FROM>

	void                       deliver( TABLE&                       table,
                                        control_block_id             owner,
                                        INPUT_FROM&&                 input_from,
                                        uint32_t                     binding,
                                        const classification&        decided,
                                        uint64_t                     now_ms );

	//  Counts and completes what a control block did.

	void                       apply_step( control_block_id        owner,
                                           const step&             taken );

	//  As above, for the packet 'decided' is about: a REFUSED step answers it as unclaimed.

	void                       apply_step( control_block_id             owner,
                                           const step&                  taken,
                                           uint32_t                     binding,
                                           const classification&        decided,
                                           uint64_t                     now_ms );

	//  Nobody took it: a datagram is refused, and anything else is dropped.

	void                       unclaimed( uint32_t                     binding,
                                          const classification&        decided,
                                          uint64_t                     now_ms );

	void                       deliver_udp_legacy( uint32_t                     binding,
                                                   const classification&        decided,
                                                   uint64_t                     now_ms );

	void                       deliver_icmp_error_legacy( const classification&        decided );

	void                       input_udp_error( const icmp_quote&          quote,
                                                const icmp_message&        message,
                                                ipv4_address               reporter );

	void                       input_dhcp( uint32_t         binding,
                                           byte_view        data,
                                           uint64_t         now_ms );

	//  The source address of a datagram sent that way.

	ipv4_address               source_for( const route_entry&        way ) const;

	//  Out of the way's binding to its next hop: at once if its hardware address is known, else held while ARP
	//      resolves it.  Only a held datagram's owner is told later that it was dropped: a failure at once is only
	//      returned, as the owner may be what is sending it.

	control_block_sender::send_result        send_ipv4( const route_entry&          way,
                                                        const ipv4_datagram&        datagram,
                                                        uint64_t                    now_ms,
                                                        control_block_id            owner );

	minstd::simple_result      send_frame( uint32_t                     binding,
                                           const ethernet_frame&        frame );

	void                       send_arp( uint32_t                  binding,
                                         uint16_t                  operation,
                                         const mac_address&        target_hardware,
                                         ipv4_address              target );

	minstd::simple_result      send_arp_request( uint32_t            binding,
                                                 ipv4_address        sender_address,
                                                 ipv4_address        target );

	//  Fails when there is no room.

	minstd::simple_result      hold( const route_entry&          way,
                                     const ipv4_datagram&        datagram,
                                     uint64_t                    now_ms,
                                     control_block_id            owner );

	void                       release( uint32_t            binding,
                                        ipv4_address        next_hop,
                                        uint64_t            now_ms );

	void                       drop_held( uint32_t            binding,
                                          ipv4_address        next_hop,
                                          send_failure        failure );

	void                       drop_all_held( uint32_t        binding );

	//  Nothing for an owner that is gone, or NO_OWNER.  Never call it from a send: the owner may be what is sending.

	void                       notify_send_failed( control_block_id        owner,
                                                   send_failure            failure );

	//  What was learned or held under the binding's address, which is changing.

	void                       forget_link_state( uint32_t        binding );

	//  An error about the datagram 'quote' begins, unless RFC 1122 3.2.2 forbids one, it is rate-limited, or the next
	//      hop isn't known: a forged source must not cost an ARP exchange.

	void                       send_icmp_error( uint32_t                        binding,
                                                byte_view                       quote,
                                                const icmp_error_fields&        error,
                                                uint64_t                        now_ms );

	void                       apply_dhcp( uint32_t                  binding,
                                           dhcp_client::event        event );

	void                       apply_claim( uint32_t                    binding,
                                            address_claim::event        event );

	void                       suspend_address( uint32_t        binding );

	void                       recheck( uint32_t        binding,
                                        uint64_t        now_ms );
};
