// Copyright 2026 Stephan Friedl. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

#pragma once

#include <stdint.h>

#include "ipv4_address.h"

namespace minimaltcpip
{
    //  One interface's IPv4 configuration.  With no address, only the limited broadcast reaches it.

    struct interface_configuration
    {
        ipv4_address        ip_address_;
        uint32_t            prefix_length_ = 0;
        ipv4_address        gateway_ip_address_;               //  unspecified: none
        ipv4_address        dns_server_ip_address_;            //  unspecified: none

        template <typename Archive, typename Self>
        static void transfer(Archive &archive, Self &self)
        {
            archive(self.ip_address_, self.prefix_length_, self.gateway_ip_address_, self.dns_server_ip_address_);
            archive.require(self.prefix_length_ <= 32);
        }
    };
} // namespace minimaltcpip
