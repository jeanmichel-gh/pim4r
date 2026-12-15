# (S,G) source-specific joins for the producers lab: IP_ADD_SOURCE_MEMBERSHIP.
#   ruby ssm_join.rb GROUP LOCAL SECONDS SOURCE...
require 'socket'
require 'ipaddr'
# IP_ADD_SOURCE_MEMBERSHIP (39): struct ip_mreq_source { multiaddr, interface, sourceaddr }
group, local, seconds, *sources = ARGV
s = Socket.new(:INET, :DGRAM)
s.bind(Socket.sockaddr_in(5000, '0.0.0.0'))
sources.each { |src| s.setsockopt(Socket::IPPROTO_IP, 39, IPAddr.new(group).hton + IPAddr.new(local).hton + IPAddr.new(src).hton) }
sleep Float(seconds)
