ip -4 a
ipconfig
ifconfig
sudo ip link set eth0 up
sudo dhclient eth0
sudo nmcli device connect eth0
ip -4 a
ping -c 3 github.com
mkdir -p ~/AutoSOC-Pipeline/{tools/hayabusa,logs,custom_rules,scripts,reports}
cd ~/AutoSOC-Pipeline/tools/hayabusa
pwd
wget https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.0/hayabusa-4.5.0-lin-x64-gnu.zip
unzip hayabusa-4.5.0-lin-x64-gnu.zip
chmod +x hayabusa-4.5.0-lin-x64-gnu
mv hayabusa-4.5.0-lin-x64-gnu hayabusa
rm hayabusa-4.5.0-lin-x64-gnu.zip
ls -la
./hayabusa update-rules
./hayabusa --version
./hayabusa update-rules
cd ~/AutoSOC-Pipeline/tools/hayabusa
rm -f hayabus
la
ls
rm -f hayabus
rm -f hayabusa
cd ~/AutoSOC-Pipeline/tools/hayabusa
rm -f hayabusa
ls
wget https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.0/hayabusa-4.5.0-lin-x64-musl.zip
unzip hayabusa-4.5.0-lin-x64-musl.zip
chmod +x hayabusa-4.5.0-lin-x64-musl
mv hayabusa-4.5.0-lin-x64-musl hayabusa
rm hayabusa-4.5.0-lin-x64-musl.zip
ls -la
./hayabusa update-rules
./hayabusa --version
./hayabusa update-rules
