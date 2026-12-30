<?php
use IPLib\Factory as F;
require __DIR__.'/vendor/autoload.php';

function inspectCase($c) {
    [$s,$f,$peer] = [$c['input'],$c['flags'],$c['peer']];
    $a=F::parseAddressString($s,$f);
    $r=F::parseRangeString($s,$f);
    $b=F::parseAddressString($peer,$f);
    $out=[];
    if ($a) {
        $v4=$a->getAddressType()===4;
        $out['address']=[(string)$a,$a->getComparableString(),$a->getBits(),$a->getReverseDNSLookupName(),
            (string)$a->getNextAddress(),(string)$a->getPreviousAddress(),(string)$a->shift(-7),(string)$a->shift(9),
            (string)($b?$a->add($b):null), (string)$a->getAddressAtOffset('-1001'),
            ...($v4?[$a->toOctal(),$a->toOctal(true),$a->toHexadecimal(),$a->toHexadecimal(true),(string)$a->toIPv6(),(string)$a->toIPv6IPv4Mapped()]:
            [(string)$a->toIPv4(),$a->toMixedIPv6IPv4String(),$a->toMixedIPv6IPv4String(true,true)])];
        if ($b && $a->getAddressType()===$b->getAddressType()) {
            $out['cover']=(string)F::getRangeFromBoundaries($a,$b);
            if ($c['blocks']) $out['blocks']=array_map('strval',F::getRangesFromBoundaries($a,$b));
        }
    }
    if ($r) {
        $p=$r->getNetworkPrefix();
        $out['range']=[(string)$r,$r->toString(true),$r->getComparableStartString(),$r->getComparableEndString(),
            (string)$r->getSubnetMask(),(string)$r->asSubnet(),(string)$r->asPattern(),(string)$r->getExactSize(),
            (string)$r->getRangeType(),(string)$r->getAddressAtOffset('-2'),(string)$r->getAddressAtOffset('2'),
            ($b && $b->matches($r))?'yes':'no'];
        $out['dns']=$r->getReverseDNSLookupName();
        $out['split']=array_map('strval',$r->split(min($p+1,$r->getStartAddress()::getNumberOfBits())));
    }
    return $out;
}
$stream=in_array('--stream',$argv,true);
$in=$stream?STDIN:fopen(__DIR__.'/../cases/addresses.jsonl','r');
$out=$stream?STDOUT:fopen(__DIR__.'/../fixtures/addresses.jsonl','w');
while (($line=fgets($in))!==false) {
    $c=json_decode($line,true,512,JSON_THROW_ON_ERROR);
    $c['expected']=(object)inspectCase($c);
    fwrite($out,json_encode($c,JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR)."\n");
}
