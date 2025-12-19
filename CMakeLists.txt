cmake_minimum_required(VERSION 3.20)
project(rdsos_wifi_analyzer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ON)
set(CMAKE_AUTORCC ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets)

find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED libpcap)

add_executable(rdsos_wifi_analyzer
  src/main.cpp
  src/MainWindow.cpp
  src/MainWindow.h
  src/ChannelGraph.cpp
  src/ChannelGraph.h
  src/WifiScanner.cpp
  src/WifiScanner.h
  src/MonitorMode.cpp
  src/MonitorMode.h
  src/PcapSniffer.cpp
  src/PcapSniffer.h
  src/PacketParser.cpp
  src/PacketParser.h
  src/models.h
  src/OuiLookup.cpp
  src/OuiLookup.h
)

target_include_directories(rdsos_wifi_analyzer PRIVATE
  ${PCAP_INCLUDE_DIRS}
)

target_link_libraries(rdsos_wifi_analyzer PRIVATE
  Qt6::Widgets
  ${PCAP_LIBRARIES}
)
