from __future__ import annotations

from typing import List

# ═══════════════════════════════════════════════════════════════
# BUILT-IN STARTER WORDLIST  (~500 common passwords)
# ═══════════════════════════════════════════════════════════════

_BUILTIN_WORDLIST_RAW = """
    password 123456 123456789 12345678 12345 1234567 1234567890 qwerty abc123 password1
    111111 123123 admin letmein welcome monkey dragon master sunshine princess
    football iloveyou 1234 000000 passw0rd shadow superman michael ashley qwertyuiop
    hello freedom whatever qazwsx trustno1 654321 jordan harley hunter buster
    soccer baseball tigger charlie andrew michelle love jessica asshole 696969
    pepper daniel access 123321 batman starwars thomas summer george computer
    maggie pass hockey killer mustang 121212 jennifer zxcvbnm 555555 88888888
    password123 secret asdfgh ginger matrix mordor flower hottie loveme zaq1zaq1
    password12 1q2w3e4r 1qaz2wsx qwerty123 aaaaaa 1111 abcdef abcd1234 test test123
    root toor oracle changeme default guest user login admin123 P@ssw0rd
    Passw0rd Welcome1 Welcome123 Spring2024 Summer2024 Winter2024 Autumn2024 January February March
    April May June July August September October November December monday
    tuesday wednesday thursday friday saturday sunday red blue green yellow
    orange purple black white silver gold cat dog bird fish
    horse tiger lion eagle snake wolf bear fox shark apple
    banana grape cherry lemon mango peach berry melon chocolate coffee
    cookie candy sugar honey butter cheese bacon pizza newyork london
    paris tokyo berlin madrid rome moscow dubai sydney chelsea arsenal
    liverpool barcelona juventus bayern chicago boston dallas samsung google amazon
    netflix spotify twitter facebook youtube instagram qwe123 asd123 zxc123 123qwe
    112233 998877 445566 778899 135790 246810 maxwell oliver william james
    john robert david richard joseph charles chris paul mark donald
    steven kevin brian edward mary patricia linda barbara elizabeth susan
    margaret dorothy lisa nancy karen betty helen sandra donna carol
    ruth sharon laura cynthia dragon123 shadow123 master123 ninja samurai warrior
    hunter2 gandalf frodo legolas aragorn gimli boromir sauron smaug bilbo
    thorin pippin merry samwise matrix1 neo trinity morpheus cypher agent
    smith zion nebuchadnezzar spiderman ironman hulk thor captain america wolverine
    deadpool flash aquaman cyborg joker bane riddler penguin catwoman robin
    nightwing soccer1 football1 baseball1 hockey1 tennis golf cricket rugby boxing
    karate guitar piano drums violin trumpet flute saxophone bass synth
    vocal nintendo playstation xbox sega atari steam minecraft fortnite roblox
    pokemon pikachu charizard bulbasaur squirtle mewtwo mew eevee snorlax gengar
    lugia happy lucky sunny stormy cloudy rainy snowy windy foggy
    misty liberty justice peace hope faith trust honor glory alpha
    bravo delta echo foxtrot hotel india juliet kilo lima mike
    november oscar papa quebec romeo sierra tango uniform victor whiskey
    xray yankee zulu zero one two three four five six
    seven eight nine ten eleven twelve twenty spring autumn winter
    morning evening midnight noon dawn dusk secret1 secret123 letmein1 letmein123
    opensesame abracadabra hocuspocus shazam presto bingo qazxsw edcrfv tgbyhn ujmik
    polkij mnbvcx lkjhgf poiuyt rewqas zxcvbn toyota honda nissan mazda
    subaru ferrari porsche lambo tesla bmw mercedes audi volvo jeep
    ford chevy dodge buick lexus acura jasmine rose lily daisy
    violet iris poppy tulip orchid jade amber crystal pearl ruby
    diamond emerald sapphire opal topaz garnet rocket planet galaxy comet
    meteor saturn jupiter mars venus mercury neptune pluto earth moon
    star nova cosmos orbit lunar solar hacker coder ninja2 root123
    sysadmin network server client database backup firewall router switch gateway
    proxy vpn ssh telnet ftp http money cash dollar euro
    pound yen bitcoin ethereum crypto wallet ocean river lake mountain
    valley desert forest jungle island beach coffee123 pizza123 burger taco
    sushi ramen noodle pasta steak salad winter2025 summer2025 spring2025 autumn2025
    password2024 password2025 admin2024 admin2025 welcome2024 welcome2025 monkey1 dragon1 princess1 flower1
    iloveyou1 sunshine1 superman1 batman1 shadow1 master1 qwerty1 abc1234 passw0rd1 letmein2
    welcome01 admin01 root01 test01 guest01 login01 7777777 123454321 1q2w3e 1q2w3e4r5t
"""

def builtin_wordlist() -> List[str]:
    return _BUILTIN_WORDLIST_RAW.split()
