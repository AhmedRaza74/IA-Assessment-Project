<?php
/* Bootstrap only the dedicated, freshly installed IA-pfSense VM. */
require_once('/etc/inc/config.inc');
$secrets = json_decode(file_get_contents('/mnt/bootstrap/SECRETS.JSON'), true, 512, JSON_THROW_ON_ERROR);
if (config_get_path('interfaces/lan/ipaddr') !== '192.168.1.1' || config_get_path('interfaces/opt1')) {
    throw new RuntimeException('Expected fresh lab configuration; refusing to overwrite');
}
copy('/conf/config.xml', '/conf/ia-before-network.xml');
config_set_path('system/hostname', 'ia-firewall');
config_set_path('system/domain', 'lab.home.arpa');
config_set_path('system/timezone', 'Asia/Karachi');
config_set_path('system/webgui/noantilockout', true);
config_set_path('system/ssh', ['enable' => 'enabled', 'sshdkeyonly' => 'enabled']);
config_del_path('interfaces/wan/ipaddrv6');
config_del_path('interfaces/wan/dhcp6-ia-pd-len');
config_set_path('interfaces/lan/ipaddr', '10.77.20.1');
config_set_path('interfaces/lan/subnet', '24');
config_set_path('interfaces/lan/descr', 'TARGETS');
config_set_path('interfaces/opt1', ['if' => 'em2', 'descr' => 'MGMT', 'enable' => true,
    'ipaddr' => '192.168.56.2', 'subnet' => '24']);
config_set_path('dhcpd/lan/range', ['from' => '10.77.20.100', 'to' => '10.77.20.199']);
foreach (config_get_path('system/user', []) as $i => $user) {
    if ($user['name'] === 'admin') {
        unset($user['password'], $user['md5-hash'], $user['sha512-hash']);
        $user['bcrypt-hash'] = password_hash($secrets['password'], PASSWORD_BCRYPT);
        $user['authorizedkeys'] = base64_encode($secrets['public_key'] . "\n");
        config_set_path("system/user/$i", $user);
    }
}
function rule($if, $type, $protocol, $source, $destination, $description, $id) {
    $r = ['type'=>$type, 'interface'=>$if, 'ipprotocol'=>'inet', 'source'=>$source,
        'destination'=>$destination, 'descr'=>$description, 'tracker'=>(string)$id];
    if ($protocol) $r['protocol']=$protocol;
    if ($type === 'block') $r['log']=true;
    return $r;
}
$rules = [];
foreach (['443','22'] as $port) $rules[] = rule('opt1','pass','tcp',
    ['address'=>'192.168.56.1'], ['network'=>'(self)','port'=>$port], 'IA Windows management '.$port, 1777000000+(int)$port);
$rules[] = rule('opt1','pass','icmp', ['address'=>'192.168.56.1'], ['network'=>'(self)'], 'IA Windows ping firewall',1777001000);
$rules[] = rule('opt1','pass',null, ['address'=>'192.168.56.10'], ['network'=>'lan'], 'IA Nessus to isolated targets',1777001001);
$rules[] = rule('opt1','pass','tcp', ['address'=>'192.168.56.1'], ['network'=>'lan','port'=>'80'], 'IA Windows target HTTP',1777001002);
$rules[] = rule('opt1','pass','icmp', ['address'=>'192.168.56.1'], ['network'=>'lan'], 'IA Windows ping targets',1777001003);
$rules[] = rule('opt1','block',null, ['any'=>true], ['any'=>true], 'IA deny other management traffic',1777001004);
$rules[] = rule('lan','pass','icmp', ['network'=>'lan'], ['address'=>'10.77.20.1'], 'IA targets ping gateway',1777002000);
$rules[] = rule('lan','block',null, ['any'=>true], ['any'=>true], 'IA isolate targets from management and Internet',1777002001);
config_set_path('filter/rule', $rules);
write_config('IA isolated target network and host-only management bootstrap');
echo "IA configuration saved; shut down and attach management NIC before boot.\n";
