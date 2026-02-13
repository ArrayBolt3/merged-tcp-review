#!/usr/bin/python3 -su

## Copyright (C) 2018 - 2025 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

import json
import os
from subprocess import call

from . import info
from .edit_etc_resolv_conf import edit_etc_resolv_conf_add
from .tor_status import write_to_temp_then_move

whonix = os.path.exists('/usr/share/anon-gw-base-files/gateway')

torrc_file_path = '/usr/local/etc/torrc.d/40_tor_control_panel.conf'
torrc_user_file_path = '/usr/local/etc/torrc.d/50_user.conf'

bridges_default_path = '/usr/share/anon-connection-wizard/bridges_default'

command_useBridges = 'UseBridges 1\n'

bridges_command = ['ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy\n',
                   'ClientTransportPlugin snowflake exec /usr/bin/snowflake-client\n',
                   'ClientTransportPlugin meek_lite exec /usr/bin/obfs4proxy\n']

## TODO: Can we rename this to "bridge_types"?
bridges_type = ['obfs4',
                'snowflake',
                'meek',
                'Custom bridges']

proxy_torrc = ['HTTPSProxy',
               'Socks4Proxy',
               'Socks5Proxy']

proxies = ['HTTP / HTTPS',
           'SOCKS4',
           'SOCKS5']

proxy_auth = ['HTTPSProxyAuthenticator',
              'Socks5ProxyUsername',
              'Socks5ProxyPassword']


def torrc_path():
    return torrc_file_path


## TODO: Function could use a better name.
def user_path():
    return torrc_user_file_path


def gen_torrc(args):
    bridge_type = str(args[0]) if len(args) > 0 else 'None'
    print(f"DEBUG bridge_type from gen_torrc : {bridge_type} ")
    custom_bridges = str(args[1]) if len(args) > 1 else 'error-unknown-bridge-type'
    print(f"DEBUG custom_bridges from gen_torrc : {custom_bridges}")
    proxy_type = str(args[2]) if len(args) > 2 else 'None'

    torrc_content = ['%s# %s\n' % (info.torrc_text(), torrc_user_file_path), 'DisableNetwork 0\n']

    ## TODO: Prefer "a != b" over "not a == b".
    if not bridge_type == 'None':
        if bridge_type in bridges_type:
            torrc_content.append(command_useBridges)
            torrc_content.append(bridges_command[bridges_type.index(bridge_type)])
            bridges = json.loads(open(bridges_default_path).read())
            for bridge in bridges['bridges'][bridge_type]:
                if bridge.strip():
                    torrc_content.append('{0}\n'.format(bridge))
    else:
        ## TODO: This does nothing because we aren't joining the elements of
        ## torrc_content with newlines.
        torrc_content.append('')

    if not custom_bridges == 'None':
        ## TODO: We just printed this debugging info above.
        print(f"DEBUG custom bridges / {custom_bridges}")
        ## TODO: Explicitly split on spaces?
        bridge = str(custom_bridges.split()[0]) #.lower()
        torrc_content.append('# Custom briges are used\n')
        torrc_content.append(command_useBridges)
        torrc_content.append(bridges_command[bridges_type.index(bridge)])
        bridge_custom_list = custom_bridges.split('\n')
        for bridge in bridge_custom_list:
            if bridge.strip():
                torrc_content.append('Bridge {0}\n'.format(bridge))
    else:
        ## TODO: This is a no-op.
        torrc_content.append('')

    # Required for meek and snowflake only.
    # https://forums.whonix.org/t/censorship-circumvention-tor-pluggable-transports/2601/9
    if bridge_type.startswith('meek') or bridge_type.startswith('snowflake'):
        edit_etc_resolv_conf_add()

    if proxy_type != 'None' and len(args) >= 7:
        proxy_ip = str(args[3])
        proxy_port = str(args[4])
        proxy_username = str(args[5])
        proxy_password = str(args[6])

        if proxy_type in proxies and proxy_ip and proxy_port:
            torrc_content.append('{0} {1}:{2}\n'.format(proxy_torrc[proxies.index(proxy_type)],
                                                        proxy_ip, proxy_port))
            if proxy_username:
                if proxy_type == proxies[0]:
                    torrc_content.append('{0} {1}:{2}\n'.format(proxy_auth[0], proxy_username,
                                                                proxy_password))
                if proxy_type == proxies[2]:
                    torrc_content.append('{0} {1}\n'.format(proxy_auth[1], proxy_username))
                    if proxy_password:
                        torrc_content.append('{0} {1}\n'.format(proxy_auth[2], proxy_password))
    else:
        ## TODO: This is a no-op.
        torrc_content.append('')

    final_torrc_content = ''.join(torrc_content)
    write_to_temp_then_move(final_torrc_content)


## TODO: This routine needs to strictly validate the data it reads, otherwise
## we risk bugs if someone messes up the file manually.
def parse_torrc():
    ## Make sure Torrc exists.
    command = 'leaprun tor-config-sane'
    call(command, shell=True)

    if os.path.exists(torrc_file_path):
        ## TODO: Leaves a dangling file handle, doesn't handle exceptions,
        ## doesn't specify encoding, reads the entire content of the file
        ## multiple times, can be tricked by strings within comments. Fix.
        use_bridge = 'UseBridges' in open(torrc_file_path).read()
        use_custom_bridges = '# Custom briges are used' in open(torrc_file_path).read()
        use_proxy = 'Proxy' in open(torrc_file_path).read()

        bridge_type = ''

        if use_bridge:
            ## TODO: Handle exceptions, specify encoding, also this is now the
            ## fourth time we're reading this file's contents
            with open(torrc_file_path, 'r') as f:
                for line in f:
                    ## TODO: A comment might start with spaces before the #
                    ## symbol.
                    if line.startswith('#'):
                        continue

                    if line.startswith('Bridge'):
                        line = line.split()
                        # The bridge name is 'meek_lite', the bridge type is 'meek'
                        if line[1].startswith('meek_lite'):
                            line[1] = 'meek'
                        bridge_type = line[1]

                    ## TODO: Inefficient, we could skip this loop entirely if
                    ## custom bridges are in use.
                    if use_custom_bridges:
                        bridge_type = 'Custom bridges'
            ## TODO: It's possible for bridge_type to be an empty string at
            ## the end of the loop.
        else:
            bridge_type = 'None'

        if use_proxy:
            auth_check = False
            proxy_type = proxy_ip = proxy_port = proxy_username = proxy_password = ''
            ## TODO: Specify encoding, and we're now up to reading the file
            ## five times
            with open(torrc_file_path, 'r') as f:
                for line in f:
                    ## TODO: Doesn't skip comment lines! Also, we probably
                    ## need to handle inline comments.
                    line = line.strip()
                    if not line:
                        continue

                    parts = line.split()
                    if len(parts) < 2:
                        continue

                    key, value = parts[0], parts[1]

                    if key in proxy_torrc:
                        proxy_type = proxies[proxy_torrc.index(key)]
                        if ':' in value:
                            ip_port = value.split(':', 1)
                            proxy_ip = ip_port[0]
                            ## TODO: The 'if len...' bit here is redundant;
                            ## if ':' exists in the string, it will split into
                            ## at least two values, even if they're both empty
                            ## strings.
                            proxy_port = ip_port[1] if len(ip_port) > 1 else ''
                        continue

                    if key == proxy_auth[0]:  # HTTPSProxyAuthenticator
                        auth_check = True
                        if ':' in value:
                            user_pass = value.split(':', 1)
                            proxy_username = user_pass[0]
                            ## TODO: Redundant 'if len...'.
                            proxy_password = user_pass[1] if len(user_pass) > 1 else ''
                        continue

                    if key == proxy_auth[1]:  # Socks5ProxyUsername
                        auth_check = True
                        proxy_username = value
                        continue

                    if key == proxy_auth[2]:  # Socks5ProxyPassword
                        auth_check = True
                        proxy_password = value
                        continue

            if not auth_check:
                ## TODO: These are already set to empty strings above.
                proxy_username = ''
                proxy_password = ''

        else:
            ## TODO: We could initialize all of these to these values at the
            ## beginning and avoid the need for an else block.
            proxy_type = 'None'
            proxy_ip = ''
            proxy_port = ''
            proxy_username = ''
            proxy_password = ''

        return (bridge_type, proxy_type, proxy_ip, proxy_port, proxy_username, proxy_password)

    return None
