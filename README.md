# EasyFrames (`ef`)

This is a small and simple command-line tool for network testing. The tool makes
it simple to compose a frame, inject and express what and where frames are
expected to be received.

The tool can be used as a stand-alone tool, or it can be integrated in other
scripts or testing frame works.

To learn more, have a look at the help message below.

    $ ef -h
    Usage: ef [options] <command> args [<command> args]...
    
    The ef (easy frame) tool allow to easily transmit frames, and
    optionally specify what frames it expect to receive.
    
    Options:
      -h                    Top level help message.
      -t <timeout-in-ms>    When listening on an interface (rx),
         When listening on an interface (rx), the tool will always
         listen during the entire timeout period. This is needed,
         as we must also check that no frames are received during
         the test.  Default is 100ms.
    
      -c <if>,[<snaplen>],[<sync>],[<file>],[cnt]
         Capture traffic on an interface while the test is
         running. If file is not specified, then it will default
         to './<if>.pcap'. <sync> is a pcap time stamp type, for
         example adapter_unsynced, and <cnt> is the maximum number
         of frames written to the file.
         The capture is ready before the first frame is sent. It
         lasts at least the -t period, and then until no frame has
         been received on any capture interface for 200ms, or at
         most 3s more. A capture with <cnt> lasts until it has
         <cnt> frames, or at most 6s after it started.
         With the env var EF_CAPTURE_TCPDUMP=1, or when ef is built
         without libpcap, tcpdump is invoked instead:
         tcpdump -i <if> [-s <snaplen>] [-j <sync>] -w <file> -c <cnt>
    
    
    Valid commands:
      tx: Transmit a frame on a interface. Syntax:
      tx <interface> FRAME | help
    
      rx: Specify a frame which is expected to be received. If no 
          frame is specified, then the expectation is that no
          frames are received on the interface. Syntax:
      rx <interface> [FRAME] | help
    
      hex: Print a frame on stdout as a hex string. Syntax:
      hex FRAME
    
      name: Specify a frame, and provide a name (alias) for it.
            This alias can be used other places instead of the
            complete frame specification. Syntax:
      name <name> FRAME-SPEC | help
    
      pcap: Write a frame to a pcap file (appending if the file
      exists already). Syntax:
      pcap <file> FRAME | help
    
    Where FRAME is either a frame specification of a named frame.
    Syntax: FRAME ::= FRAME-SPEC | name <name>
    
    FRAME-SPEC is a textual specification of a frame.
    Syntax: FRAME-SPEC ::= [HDR-NAME [<HDR-FIELD> <HDR-FIELD-VAL>]...]...
            HDR-NAME ::= eth|stag|ctag|arp|ipv4|udp
    
    Examples:
      ef tx eth0 eth dmac ::1 smac ::2 stag vid 0x100 ipv4 dip 1 udp
    
      ef name f1 eth dmac ff:ff:ff:ff:ff:ff smac ::1\
         rx eth0 name f1\
         tx eth1 name f1
    
    A complete header or a given field in a header can be ignored by
    using the 'ign' or 'ignore' flag.
    Example:
      To ignore the ipv4 header completly:
      ef hex eth dmac 1::2 smac 3::4 ipv4 ign udp
    
      To ignore the ipv4 everything in the ipv4 header except the sip:
      ef hex eth dmac 1::2 smac 3::4 ipv4 ign sip 1.2.3.4 udp
    
      To ignore the sip field in ipv4:
      ef hex eth dmac 1::2 smac 3::4 ipv4 sip ign udp
    
    A frame can be repeated to utilize up to line speed bandwith (>512 byte frames)
    using the 'rep' or 'repeat' flag.
    Example:
       Send a frame 1 million times:
       ef tx eth0 rep 1000000 eth dmac ::1 smac ::2
       Note that the repeat flag must follow the tx <interface> key-word
       Results must be viewed through the PC or DUT interface counters, i.e. outside of 'ef'


# Build it, install run

    $ mkdir build
    $ cd build
    $ cmake ..
    $ make
    $ sudo make install


# Fuzzing

Three [libFuzzer](https://llvm.org/docs/LibFuzzer.html) harnesses exercise
ef's parsing logic with AddressSanitizer enabled:

- **fuzz-parse-bytes**:  feeds random strings to `parse_bytes()` (numeric,
  hex, IPv4, IPv6, MAC address parsing)
- **fuzz-argc-frame**: splits input on null bytes into argv and calls
  `argc_frame()` (all header and field parsers)
- **fuzz-roundtrip**: property-based test: parses a frame, serializes it,
  and asserts that the result matches its own receive filter via
  `bequal_mask()`. Uses the same input format and corpus as fuzz-argc-frame.

Build (requires clang):

    $ cmake -S . -B build-fuzz -DFUZZ_ENABLE=ON -DCMAKE_C_COMPILER=clang
    $ cmake --build build-fuzz -j$(nproc)

Run (from build-fuzz/):

    $ cd build-fuzz
    $ mkdir -p corpus-workdir
    $ ./fuzz-parse-bytes corpus-workdir ../fuzz/corpus-parse-bytes -dict=../fuzz/ef.dict -max_total_time=1200 -jobs=12 -workers=12
    $ ./fuzz-argc-frame corpus-workdir ../fuzz/corpus-argc-frame -dict=../fuzz/ef.dict -max_total_time=1200 -jobs=12 -workers=12
    $ ./fuzz-roundtrip corpus-workdir ../fuzz/corpus-argc-frame -dict=../fuzz/ef.dict -max_total_time=1200 -jobs=12 -workers=12

When two corpus directories are given, libFuzzer reads seeds from both
but writes new discoveries only to the first. This keeps the checked-in
seed corpus (`fuzz/corpus-*`) clean. The `corpus-workdir` directory is
gitignored and can be deleted at any time.

The dictionary helps the fuzzer discover valid keywords. Adjust `-jobs`
and `-workers` to match available cores. Each job writes its own log to
`fuzz-<N>.log`.

If a crash is found, libFuzzer writes a `crash-<hash>` file that can be
reproduced with:

    $ ./fuzz-parse-bytes crash-<hash>
