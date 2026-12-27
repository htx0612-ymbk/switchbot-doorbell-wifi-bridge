#requires -Version 5.1
# 主屏连接检查 2.0   Windows PowerShell 5.1   离线单文件版
# 只观察开始记录之后的无线事件和地址状态。密码只在 Windows 的 Wi-Fi 菜单输入。
# 即使没有授权运行 PowerShell 脚本，也无需更改策略，另有独立的 EXE 版。
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or [Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    throw '脚本版需要 Windows PowerShell 5.1 的 STA 模式。也可以使用独立的 IPC-Check-v2.exe。'
}
if (('BellCheck.Program' -as [type]) -and [BellCheck.Program].Assembly.GetName().Version.Major -ne 2) {
    throw '请关闭旧版工具，并在新的 Windows PowerShell 5.1 窗口运行第 2 版。'
}
if (-not ('BellCheck.Program' -as [type])) {
    $ipcSource = @'
// IPC Check. Runs as an ordinary user, with passive ACM notifications and WLAN event data.
// No WLAN scans, connection calls, profile access, active probes or Internet requests.
using System;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using System.Xml;

[assembly: System.Reflection.AssemblyTitle("主屏连接检查")]
[assembly: System.Reflection.AssemblyProduct("IPC Check")]
[assembly: System.Reflection.AssemblyVersion("2.0.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("2.0.0.0")]

namespace BellCheck {
internal sealed class Entry {
    internal int Id, Time;
    internal Guid Card;
    internal string Target="", Reason="", Status="", Error="", Rssi="", Auth="", Cipher="";
    internal ulong Session;
    internal bool Native;
    internal static bool IsTarget(string s) {
        return s!=null && Regex.IsMatch(s,@"\AIPC_[A-Fa-f0-9]{4}\z");
    }
    static string Number(string s) {
        if (String.IsNullOrEmpty(s))return "";
        uint n;
        bool ok=s.StartsWith("0x",StringComparison.OrdinalIgnoreCase)?
            UInt32.TryParse(s.Substring(2),NumberStyles.HexNumber,CultureInfo.InvariantCulture,out n):
            UInt32.TryParse(s,NumberStyles.None,CultureInfo.InvariantCulture,out n);
        return ok?n.ToString(CultureInfo.InvariantCulture):"";
    }
    internal static Entry FromXml(string xml,int sec) {
        XmlDocument doc=new XmlDocument();doc.XmlResolver=null;
        doc.LoadXml(xml);
        XmlNode id=doc.SelectSingleNode("/*[local-name()='Event']/*[local-name()='System']/*[local-name()='EventID']");
        int n;
        if(id==null||!int.TryParse(id.InnerText,out n)||!new[]{8000,8001,8002,8003,11000,11001,11002,11004,11005,11006,11010}.Contains(n))return null;
        Dictionary<string,string> d=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        foreach(XmlNode x in doc.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']")){
            if(x.Attributes["Name"]==null)continue;
            string key=x.Attributes["Name"].Value;
            switch(key){
                case "SSID":case "InterfaceGuid":case "DeviceGuid":case "ConnectionId":
                case "ReasonCode":case "ErrorCode":case "Dot11StatusCode":case "RSSI":
                case "AuthVal":case "CipherVal":d[key]=x.InnerText;break;
            }
        }
        Func<string,string> get=k=>d.ContainsKey(k)?d[k]:"";
        Entry e=new Entry {Id=n,Time=sec};
        if(!Guid.TryParse(get("InterfaceGuid"),out e.Card))Guid.TryParse(get("DeviceGuid"),out e.Card);
        // Keep only a state change for foreign networks. Do not retain their names.
        if(!IsTarget(get("SSID")))return n==8000||n==8001||n==8003?e:null;
        e.Target=get("SSID");
        string conn=get("ConnectionId");
        if(conn.StartsWith("0x",StringComparison.OrdinalIgnoreCase))
            UInt64.TryParse(conn.Substring(2),NumberStyles.HexNumber,CultureInfo.InvariantCulture,out e.Session);
        else UInt64.TryParse(conn,out e.Session);
        e.Reason=Number(get("ReasonCode"));e.Status=Number(get("Dot11StatusCode"));e.Error=Number(get("ErrorCode"));
        int signal;if(int.TryParse(get("RSSI"),out signal)&&signal>=-110&&signal<0)e.Rssi=signal.ToString();
        switch(Number(get("AuthVal"))){
            case "1":e.Auth="Open";break;case "4":e.Auth="WPA-PSK";break;case "7":e.Auth="WPA2-PSK";break;
            case "9":e.Auth="WPA3-SAE";break;
        }
        switch(Number(get("CipherVal"))){
            case "2":e.Cipher="TKIP";break;case "4":e.Cipher="CCMP";break;
            case "8":e.Cipher="GCMP";break;
        }
        return e;
    }
    internal string Details(){
        string s=Id.ToString();
        if(Status.Length>0)s+="  802.11="+Status;
        if(Reason!=""&&Reason!="0")s+="  Reason="+Reason;
        if(Error!=""&&Error!="0")s+="  Error="+Error;
        if(Rssi!="")s+="  "+Rssi+" dBm";
        return s;
    }
}

// Subscribe only to auto-configuration (ACM). No WlanQueryInterface/current-connection call.
internal sealed class Listener:IDisposable {
    [StructLayout(LayoutKind.Sequential)]
    struct Notice {public uint Source,Code;public Guid Card;public uint Size;public IntPtr Data;}
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    delegate void Handler(ref Notice n,IntPtr context);
    [DllImport("wlanapi.dll")]static extern uint WlanOpenHandle(uint v,IntPtr reserved,out uint negotiated,out IntPtr handle);
    [DllImport("wlanapi.dll")]static extern uint WlanCloseHandle(IntPtr h,IntPtr reserved);
    [DllImport("wlanapi.dll")]static extern uint WlanRegisterNotification(IntPtr h,uint source,bool dup,Handler handler,IntPtr context,IntPtr res,out uint previous);
    IntPtr handle;
    readonly Handler callback;
    readonly Stopwatch clock;
    internal readonly ConcurrentQueue<Entry> Queue=new ConcurrentQueue<Entry>();
    internal bool Available;
    internal Listener(Stopwatch c){
        clock=c;callback=OnNotice;
        try{
            uint ver,old;
            if(WlanOpenHandle(2,IntPtr.Zero,out ver,out handle)==0)
                Available=WlanRegisterNotification(handle,8,false,callback,IntPtr.Zero,IntPtr.Zero,out old)==0;
        }catch(Exception){Available=false;}
    }
    void OnNotice(ref Notice n,IntPtr ignored){
        try {
            if(n.Source!=8||n.Size<564||n.Data==IntPtr.Zero)return;
            Entry e=Read(n.Code,n.Card,n.Data,(int)clock.Elapsed.TotalSeconds);
            if(e!=null)Queue.Enqueue(e);
        }catch(Exception){}
    }
    internal static Entry Read(uint code,Guid card,IntPtr data,int when){
        // WLAN_CONNECTION_NOTIFICATION_DATA: skip the entire profile name and never read profile XML.
        int id;
        switch(code){case 9:id=8000;break;case 10:id=8001;break;case 11:id=8002;break;
            case 20:case 21:id=8003;break;default:return null;}
        uint reason=unchecked((uint)Marshal.ReadInt32(data,560));
        if(code==10&&reason!=0)id=8002;
        Entry e=new Entry{Native=true,Card=card,Id=id,Time=when};
        if(Marshal.ReadInt32(data,516)==8){
            byte[] b=new byte[8];Marshal.Copy(IntPtr.Add(data,520),b,0,8);
            string s=Encoding.ASCII.GetString(b);
            if(Entry.IsTarget(s)){e.Target=s;if(reason!=0)e.Reason=reason.ToString(CultureInfo.InvariantCulture);}
        }
        return e;
    }
    public void Dispose(){
        if(handle==IntPtr.Zero)return;
        try{uint old;WlanRegisterNotification(handle,0,false,null,IntPtr.Zero,IntPtr.Zero,out old);WlanCloseHandle(handle,IntPtr.Zero);}
        catch(Exception){}
        handle=IntPtr.Zero;GC.KeepAlive(callback);
    }
}

internal sealed class Journal {
    const string Channel="Microsoft-Windows-WLAN-AutoConfig/Operational";
    readonly DateTime from;
    readonly HashSet<long> seen=new HashSet<long>();
    internal bool Available,Partial;
    internal Journal(DateTime start){from=start;}
    internal List<Entry> Poll(){
        List<Entry> batch=new List<Entry>();
        try {
            string query="*[System[Provider[@Name='Microsoft-Windows-WLAN-AutoConfig'] and "+
                "(EventID=8000 or EventID=8001 or EventID=8002 or EventID=8003 or EventID=11000 or EventID=11001 or EventID=11002 or EventID=11004 or EventID=11005 or EventID=11006 or EventID=11010) and "+
                "TimeCreated[@SystemTime>='"+from.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'",CultureInfo.InvariantCulture)+"']]]";
            using(var reader=new EventLogReader(new EventLogQuery(Channel,PathType.LogName,query){ReverseDirection=true})){
                Available=true;
                for(int i=0;i<400;i++){
                    using(EventRecord item=reader.ReadEvent()){
                        if(item==null)break;
                        if(!item.RecordId.HasValue||!item.TimeCreated.HasValue)continue;
                        if(!seen.Add(item.RecordId.Value))break;
                        double elapsed=(item.TimeCreated.Value.ToUniversalTime()-from).TotalSeconds;
                        if(elapsed<0||elapsed>CheckForm.Limit+60)continue;
                        try{
                            Entry row=Entry.FromXml(item.ToXml(),(int)elapsed);
                            if(row!=null)batch.Add(row);
                        }catch(Exception){Partial=true;}
                    }
                }
            }
        }catch(Exception){Available=false;}
        batch.Reverse();return batch;
    }
}

internal sealed class IpSample {
    internal string Address="",GatewayText="";
    internal bool Auto,Lease,Local,Valid,Readable=true,Up=true,GatewayKnown=true;
    internal readonly List<string> Rows=new List<string>();
    internal readonly HashSet<string> Addresses=new HashSet<string>();
    internal string Gate{get{return !GatewayKnown?"读取失败":GatewayText==""?"无":GatewayText;}}
    internal string Lines{get{return Rows.Count==0?"IPv4    暂无可用地址    子网掩码    —":String.Join(Environment.NewLine,Rows);}}
    internal string Key{get{return Lines+"    默认网关    "+Gate+"    DHCP 开关    "+(Auto?"开":"关");}}
    internal static bool LinkLocal(IPAddress ip){
        byte[] b=ip.GetAddressBytes();return b.Length==4&&b[0]==169&&b[1]==254;
    }
    internal void Add(IPAddress ip,string mask,bool lease){
        if(ip.AddressFamily!=AddressFamily.InterNetwork||IPAddress.IsLoopback(ip)||ip.Equals(IPAddress.Any)||ip.GetAddressBytes()[0]>=224)return;
        bool local=LinkLocal(ip);
        if(local)Local=true;
        string address=ip.ToString();
        if(!Addresses.Add(address))return;
        Rows.Add("IPv4    "+address+"    子网掩码    "+mask+"    "+(local?"链路本地":lease?"DHCP":""));
        if(!local&&(!Valid||lease)){Address=address;Lease=lease;Valid=true;}
    }
    internal static Dictionary<Guid,IpSample> Cards(){
        var result=new Dictionary<Guid,IpSample>();
        foreach(NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces()){
            Guid id;
            if(ni.NetworkInterfaceType!=NetworkInterfaceType.Wireless80211||!Guid.TryParse(ni.Id,out id))continue;
            IpSample s=new IpSample();result[id]=s;
            try{
                s.Up=ni.OperationalStatus==OperationalStatus.Up;
                if(!s.Up)continue;
                IPInterfaceProperties p=ni.GetIPProperties();
                var props=p.GetIPv4Properties();
                if(props==null){s.Readable=false;continue;}
                s.Auto=props.IsDhcpEnabled;
                try{
                    s.GatewayText=String.Join(", ",p.GatewayAddresses.Select(x=>x.Address)
                        .Where(a=>a.AddressFamily==AddressFamily.InterNetwork&&!a.Equals(IPAddress.Any))
                        .Select(a=>a.ToString()).Distinct().OrderBy(x=>x));
                }catch(Exception){s.GatewayKnown=false;}
                foreach(UnicastIPAddressInformation a in p.UnicastAddresses){
                    if(a.Address.AddressFamily!=AddressFamily.InterNetwork||
                       a.DuplicateAddressDetectionState!=DuplicateAddressDetectionState.Preferred)continue;
                    string mask="未读取";
                    try{var m=a.IPv4Mask;if(m!=null)mask=m.ToString();}catch(Exception){}
                    bool lease=false;
                    try{lease=a.PrefixOrigin==PrefixOrigin.Dhcp||a.SuffixOrigin==SuffixOrigin.OriginDhcp;}catch(Exception){}
                    s.Add(a.Address,mask,lease);
                }
                s.Rows.Sort(StringComparer.Ordinal);
            }catch(Exception){s.Readable=false;}
        }
        return result;
    }
}

internal sealed class Result {
    internal string Heading,Link,Security,Wifi,Ip,Advice,Summary;
    internal bool Good;
}
internal sealed class Tracker {
    internal bool JournalOk,NativeOk,Partial,Conflict,Left,CardSeen,ReadError,EverUp;
    internal readonly List<Entry> Log=new List<Entry>(),Realtime=new List<Entry>();
    internal string Locked="";
    internal Guid Active=Guid.Empty;
    internal int UpAt,Stable,SampleSeconds,LastRead=-1;
    internal bool SawLocal,SawManual,SawPrior,HasIP,HasDHCP;
    internal int MarkAt=-1,InterruptAt=-1;
    internal string ScreenResult="未确认";
    internal IpSample Latest;
    internal int LatestAt=-1;
    readonly List<string> timeline=new List<string>();
    string lastAddress="",markKey="";
    bool gap,changed,missed;
    int afterSamples,runStart=-1;
    ulong session;
    readonly Dictionary<Guid,int> closed=new Dictionary<Guid,int>();
    internal Dictionary<Guid,IpSample> Before=new Dictionary<Guid,IpSample>();
    void Note(int sec,string description){
        timeline.Add("+"+Time(sec)+"    "+description);
    }
    void ResetAddress(){
        Stable=0;lastAddress="";SawLocal=SawManual=SawPrior=HasDHCP=HasIP=false;
    }
    void StopTracking(int sec,string why){
        Note(sec,why);
        closed[Active]=sec;
        Active=Guid.Empty;session=0;Left=true;ResetAddress();runStart=-1;
        if(MarkAt>=0&&InterruptAt<0)InterruptAt=sec;
    }
    internal void Accept(Entry e){
        bool target=e.Target!="";
        if(target) {
            if(Locked=="")Locked=e.Target;
            if(e.Target!=Locked){Conflict=true;target=false;}
        }
        if(target){
            (e.Native?Realtime:Log).Add(e);
            if(e.Id==8001)EverUp=true;
        }
        if(e.Card==Guid.Empty||Conflict)return;
        bool same=e.Card==Active;
        if(same&&e.Time<UpAt-1)return;
        // Either source may deliver the only disconnect. Ignore delayed duplicates from the prior connection.
        if(same&&e.Time>=UpAt){
            if(e.Id==8003&&target&&(e.Native||session==0||e.Session==0||session==e.Session)){
                StopTracking(e.Time,"主屏 Wi-Fi 断开");return;
            }
            if(!target&&e.Id==8001){StopTracking(e.Time,"切换网络，停止跟踪主屏");return;}
            if((e.Id==8000||e.Id==8002)&&(e.Native||e.Time>UpAt)){
                StopTracking(e.Time,"出现新的连接尝试或失败，跟踪中断");return;
            }
            if(!target&&e.Id==8003&&e.Time>UpAt){StopTracking(e.Time,"无线网卡报告断开，跟踪中断");return;}
            if(target&&e.Id==8001&&((session!=0&&e.Session!=0&&session!=e.Session)||
                (e.Native&&e.Time>UpAt+2)))StopTracking(e.Time,"观察到重新连接");
        }
        if(!target||e.Id!=8001)return;
        if(Active!=Guid.Empty&&Active!=e.Card){Conflict=true;return;}
        int stop;
        if(!e.Native&&closed.TryGetValue(e.Card,out stop)&&e.Time<=stop)return;
        if(Active==Guid.Empty){
            UpAt=e.Time;Active=e.Card;ResetAddress();LastRead=-1;runStart=-1;missed=false;
            Latest=null;LatestAt=-1;session=e.Session;
            Note(e.Time,Left?"重新连上主屏":"连上主屏");
        }else if(e.Session!=0&&session==0)session=e.Session;
    }
    internal void Mark(int sec){
        if(Active==Guid.Empty||Conflict||MarkAt>=0)return;
        MarkAt=sec;
        gap=missed||Latest==null||LastRead<0||sec-LastRead>3||runStart<0||sec-runStart<3;
        if(Latest!=null)markKey=Latest.Key;
        Note(sec,"手动标记准备按铃");
    }
    internal string Continuity(int sec){
        if(MarkAt<0)return "未标记";
        if(Conflict)return "多个目标，无法判断";
        if(InterruptAt>=0)return "跟踪在 +"+Time(InterruptAt)+" 中断"+(Active!=Guid.Empty?"，之后重连":"");
        if(gap||LastRead<0||sec-LastRead>3)return "标记前后采样不足，无法判断";
        if(sec-MarkAt<10||afterSamples<6)return "标记后观察不足 10 秒";
        return "标记后 "+(sec-MarkAt)+" 秒内未见断开"+(changed?"，地址配置有变化":"");
    }
    internal void Observe(Guid card,IpSample sample,int sec){
        if(card==Guid.Empty||card!=Active||Conflict||sec-UpAt<3||sec<=LastRead)return;
        if(sample==null||!sample.Up||!sample.Readable){
            if(!missed)Note(sec,sample!=null&&!sample.Up?"网卡报告未连接":"无法读取目标网卡");
            missed=true;runStart=-1;ResetAddress();
            if(MarkAt>=0)gap=true;
            if(sample!=null&&!sample.Up)StopTracking(sec,"网卡状态中断，停止跟踪");
            return;
        }
        if(LastRead>=0&&sec-LastRead>3){
            Note(sec,"采样间隔 "+(sec-LastRead)+" 秒");runStart=-1;
            if(MarkAt>=0)gap=true;
        }
        if(runStart<0)runStart=sec;
        missed=false;LastRead=sec;SampleSeconds++;
        if(Latest==null||Latest.Key!=sample.Key)Note(sec,sample.Key.Replace(Environment.NewLine," / "));
        Latest=sample;LatestAt=sec;
        if(MarkAt>=0&&sec>MarkAt){afterSamples++;if(markKey!=sample.Key)changed=true;}
        SawLocal=sample.Local;SawPrior=SawManual=HasDHCP=HasIP=false;
        if(!sample.Valid){Stable=0;lastAddress="";return;}
        Stable=sample.Address==lastAddress?Stable+1:1;
        lastAddress=sample.Address;
        IpSample old;
        if(Before.TryGetValue(card,out old)&&(old.Addresses.Contains(sample.Address)||old.Address==sample.Address)){
            SawPrior=true;return;
        }
        if(Stable<2)return;
        HasIP=true;HasDHCP=sample.Auto&&sample.Lease;SawManual=!sample.Auto;
    }
    internal static string Time(int s){return (s/60).ToString("00")+":"+(s%60).ToString("00");}
    internal static string Short(Entry e) {
        switch(e.Id){
            case 8000:return "开始";case 8001:return "连上";case 8002:return "失败";case 8003:return "断开";
            case 11000:return "关联";case 11001:return "关联通过";case 11002:return "关联失败";
            case 11010:return "安全协商";case 11005:return "验证通过";case 11006:return "验证失败";
            default:return "安全停止";
        }
    }
    internal Result Build(int sec){
        Result r=new Result();
        var wifi=Log.Any(e=>e.Id==8000||e.Id==8001||e.Id==8002||e.Id==11000||e.Id==11002||e.Id==11006)?Log:Realtime;
        bool connected=EverUp&&!Conflict;
        int cut=wifi.FindLastIndex(e=>e.Id==8000);
        List<Entry> recent=wifi.Skip(Math.Max(0,cut)).ToList();
        Entry end=recent.LastOrDefault(x=>x.Id==8002||x.Id==11002||x.Id==11006||x.Id==8001);
        if(end!=null&&end.Session!=0)
            recent=recent.Where(x=>(x.Session==0||x.Session==end.Session)&&x.Card==end.Card).ToList();
        int attempt=recent.FindLastIndex(e=>e.Id==11000);
        if(attempt>0)recent=recent.Skip(attempt).ToList();
        Entry failed=recent.LastOrDefault(e=>e.Id==11002||e.Id==11006||e.Id==11001||e.Id==11005);
        if(failed!=null&&failed.Id!=11002&&failed.Id!=11006)failed=null;
        Entry link=recent.LastOrDefault(e=>e.Id==11000||e.Id==11001||e.Id==11002);
        Entry auth=recent.LastOrDefault(e=>e.Id==11010||e.Id==11005||e.Id==11006);
        bool assoc=link!=null&&link.Id==11001;
        bool security=auth!=null&&auth.Id==11005;
        bool stopped=Active==Guid.Empty&&connected;
        bool enough=runStart>=0&&LastRead-runStart>=17;
        r.Link=connected||assoc||security?"已通过":link==null?"未观察到":link.Id==11002?"失败":"已开始";
        r.Security=security?"已通过":connected?"已连上":auth==null?"未观察到":auth.Id==11006?"失败":"已开始";
        r.Wifi=connected?(stopped?"曾连接，现未跟踪":"已连接"):recent.Any(e=>e.Id==8002)?"连接失败":"未确认连接";
        r.Ip="未观察到";
        if(stopped)r.Ip="已停止跟踪";
        else if(missed)r.Ip="暂时无法读取";
        else if(HasDHCP)r.Ip="DHCP 地址";
        else if(HasIP)r.Ip=SawManual?"手动配置":"已有地址";
        else if(SawPrior)r.Ip="原地址待核对";
        else if(Latest!=null&&Latest.Valid)r.Ip="地址确认中";
        else if(SawLocal)r.Ip="仅链路本地";
        else if(connected&&SampleSeconds>0)r.Ip="未见有效地址";
        if(Conflict) {
            r.Heading="记录到多个目标，需单独重测";
            r.Link=r.Security=r.Ip=r.Wifi="无法归属";
            r.Advice="本轮只尝试一个主屏热点，避免不同连接混在一起。";
        }else if(connected) {
            if(stopped){
                r.Heading="无线连接曾成功，随后停止跟踪";
                r.Advice="下方地址为停止跟踪前的记录。请保留报告，查看断开或切网时间。";
            }else if(missed){
                r.Heading="暂时无法读取目标网卡";
                r.Advice="下方保留最近一次采样。当前状态暂时无法判断。";
            }else if(HasDHCP){
                r.Heading="Wi-Fi 已连接，观察到 DHCP 地址";r.Good=true;
                r.Advice="Windows 显示有 DHCP 地址。尚未验证视频或网桥。";
            }else if(HasIP){
                r.Heading="Wi-Fi 已连接，有 IPv4 地址";
                r.Advice="地址来源未确认是本次 DHCP 分配。请保持笔记本原有设置。";
            }else if(SawPrior){
                r.Heading="无线已接通，地址与测试前相同";
                r.Advice="不能排除旧地址残留或地址复用，未判定本次 DHCP 成功。";
            }else if(SawLocal&&Latest!=null&&!Latest.Valid){
                r.Heading="Wi-Fi 已连接，当前仅有链路本地地址";
                r.Advice="这仍然可以测试按铃。当前没有观察到 DHCP 分配的正常地址。";
            }else if(enough){
                r.Heading="无线已接通，尚未见稳定的 IPv4 地址";
                r.Advice="请保留当前设置。此现象不能证明主屏没有 DHCP。";
            }else{
                r.Heading="无线已接通，等待地址状态";
                r.Advice="请在这个网络停留至少 30 秒，无 Internet 也没有关系。";
            }
        }else if(failed!=null){
            bool secFail=failed.Id==11006;
            r.Heading=secFail?"无线安全协商未通过":"无线关联未通过";
            r.Advice=secFail?"保留错误码。单凭这个结果不能判断密码是否正确。":"请保留 802.11 状态码。仅凭这一次结果不能判定存在白名单或名额限制。";
        }else if((end!=null&&end.Id==8002)||Realtime.Any(e=>e.Id==8002)){
            r.Heading="Windows 报告连接失败";
            r.Advice="未能精确定位失败阶段，请把下方摘要复制给我，暂不改动网络设置。";
        }else if(Locked!=""){
            r.Heading="已收到主屏网络事件";
            r.Advice="请等待 Windows 返回连接结果，无需反复点击连接。";
        }else if(!NativeOk&&!JournalOk){
            r.Heading="无线事件不可用";
            r.Advice="请确认笔记本 Wi-Fi 已打开。可先发送这份摘要，不需要改动安全设置。";
        }else{
            r.Heading="还没有本次主屏连接记录";
            r.Advice="先开始记录，再通过 Windows 的 Wi-Fi 菜单连接主屏。若未看到热点，请在反馈中说明。";
        }
        StringBuilder b=new StringBuilder();
        b.AppendLine("主屏连接检查  2.0    /    "+(Conflict?"多个目标":Locked==""?"等待目标":Locked)+"    /    "+Time(sec));
        b.AppendLine("无线    "+r.Wifi+"      关联    "+r.Link+"      安全    "+r.Security+"      "+r.Ip);
        if(!Conflict&&Latest!=null){
            b.AppendLine(Latest.Lines);
            b.AppendLine("默认网关    "+Latest.Gate+"    DHCP 开关    "+(Latest.Auto?"开":"关")+"    "+
                (stopped||missed?"最后采样":"采样")+" +"+Time(LatestAt));
        }else if(!Conflict){
            b.AppendLine("IPv4    未采到    子网掩码    未采到    默认网关    未采到");
        }
        b.AppendLine("准备按铃    "+(MarkAt<0?"未标记":"+"+Time(MarkAt))+"    主屏实测（手选）    "+ScreenResult);
        if(MarkAt>=0)b.AppendLine("笔记本    "+Continuity(sec));
        b.AppendLine("结果    "+r.Heading);
        if(!Conflict&&connected)b.AppendLine("跟踪    同网卡采样 "+SampleSeconds+" 次"+
            (Left?"    曾中断或切网":"")+(runStart>=0?"    最近连续采样约 "+(LastRead-runStart)+" 秒":""));
        b.AppendLine("来源    WLAN 日志 "+(JournalOk?(Partial?"部分可读":"可读"):"不可用")+
           "    实时通知 "+(NativeOk?"已开启":"不可用")+"    无线网卡 "+(CardSeen?"可见":"未确认")+(ReadError?"    地址查询异常":""));
        if(!Conflict){
            if(timeline.Count>12)b.AppendLine("仅显示最近 12 项变化");
            foreach(string row in timeline.Skip(Math.Max(0,timeline.Count-12)))b.AppendLine(row);
            Entry algo=Log.LastOrDefault(e=>e.Auth!=""||e.Cipher!="");
            if(algo!=null)b.AppendLine("协商    "+algo.Auth+" "+algo.Cipher);
            List<Entry> events=Log.Count==0?Realtime:Log;
            List<Entry> recentErrors=events.Where(e=>e.Id==11002||e.Id==11006||e.Id==8002||e.Id==8003).ToList();
            int start=Math.Max(0,recentErrors.Count-5);
            foreach(Entry e in recentErrors.Skip(start))
                b.AppendLine("+"+Time(e.Time)+"    "+Short(e)+"    "+(e.Native?"ACM  ":"")+e.Details());
            if(Log.Count>0)b.AppendLine("事件    "+(Log.Count>16?"… ":"")+String.Join(" ",Log.Skip(Math.Max(0,Log.Count-16)).Select(x=>x.Id.ToString())));
            if(Realtime.Count>0)b.AppendLine("实时    "+String.Join("  ",Realtime.Skip(Math.Max(0,Realtime.Count-6)).Select(e=>Time(e.Time)+" "+Short(e)+(e.Reason!=""?" ("+e.Reason+")":""))));
        }
        r.Summary=b.ToString().TrimEnd();return r;
    }
}

internal sealed class Capture : IDisposable {
    internal Tracker State=new Tracker();
    internal Stopwatch Clock=new Stopwatch();
    Listener acm;Journal journal;
    int lastScan=-1;
    internal int Sec{get{return (int)Clock.Elapsed.TotalSeconds;}}
    internal Capture(){
        try {State.Before=IpSample.Cards();State.CardSeen=State.Before.Count!=0;}catch(Exception){State.ReadError=true;}
        DateTime now=DateTime.UtcNow;Clock.Start();
        acm=new Listener(Clock);State.NativeOk=acm.Available;
        journal=new Journal(now);Update(true);
    }
    void Drain(){Entry e;while(acm.Queue.TryDequeue(out e))State.Accept(e);}
    internal void Update(bool force){
        Drain();
        if(lastScan==Sec&&!force)return;
        lastScan=Sec;
        foreach(Entry e in journal.Poll())State.Accept(e);
        State.JournalOk=journal.Available;State.Partial=journal.Partial;
        Drain();
        if(State.Active==Guid.Empty||State.Conflict)return;
        Guid card=State.Active;
        try{
            IpSample s;var cards=IpSample.Cards();
            State.CardSeen|=cards.Count>0;Drain();
            cards.TryGetValue(card,out s);State.Observe(card,s,Sec);
        }catch(Exception){State.ReadError=true;State.Observe(card,null,Sec);}
    }
    public void Dispose(){Clock.Stop();acm.Dispose();}
}

internal static class Output {
    internal static string Write(string dir,string report,out string location){
        string name="IPC-Report-v2-"+DateTime.Now.ToString("yyyyMMdd-HHmmss-fff",CultureInfo.InvariantCulture)+".txt";
        location="";
        foreach(var target in new[]{new[]{dir,"工具目录"},new[]{Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"桌面"},
            new[]{Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),"文档"}}){
            try{
                if(String.IsNullOrEmpty(target[0])||!Directory.Exists(target[0]))continue;
                string file=Path.Combine(target[0],name);
                using(Stream stream=new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                using(StreamWriter w=new StreamWriter(stream,new UTF8Encoding(true)))w.WriteLine(report);
                location=target[1];return file;
            }catch(Exception){}
        }
        return "";
    }
}
internal sealed class CheckForm:Form {
    readonly Color dark=Color.FromArgb(24,51,58),teal=Color.FromArgb(0,105,90),
        quiet=Color.FromArgb(71,96,103),amber=Color.FromArgb(146,67,16);
    readonly float u;
    readonly string dir;
    internal const int Limit=600;
    Capture capture;
    Timer timer=new Timer();
    Label heading,help,time,foot;
    Label[] stages=new Label[3];
    Panel bar;
    TextBox box;
    Button go,copy,open,mark;
    ComboBox screen;
    string path="",where="";
    bool preview;
    int S(int v){return (int)Math.Round(v*u);}
    T Put<T>(T c,int x,int y,int w,int h)where T:Control{
        c.SetBounds(S(x),S(y),S(w),S(h));Controls.Add(c);return c;
    }
    Font F(int size,bool bold){return new Font("Microsoft YaHei UI",size*u,bold?FontStyle.Bold:FontStyle.Regular,GraphicsUnit.Pixel);}
    Label LabelAt(string title,int size,int x,int y,int w,int h,Color color,bool bold){
        Label l=Put(new Label(),x,y,w,h);l.Font=F(size,bold);l.ForeColor=color;
        l.TextAlign=ContentAlignment.MiddleLeft;l.Text=title;l.UseMnemonic=false;return l;
    }
    Button Btn(string name,int x,int w,bool main){
        Button b=Put(new Button(),x,578,w,46);b.Text=name;b.FlatStyle=FlatStyle.Flat;b.FlatAppearance.BorderSize=0;
        b.Font=F(16,true);b.BackColor=main?teal:Color.FromArgb(224,238,235);b.ForeColor=main?Color.White:dark;
        b.Cursor=Cursors.Hand;return b;
    }
    internal CheckForm(string directory,bool sample){
        dir=directory;preview=sample;
        Size work=Screen.PrimaryScreen.WorkingArea.Size;
        float ratio;
        using(Graphics g=Graphics.FromHwnd(IntPtr.Zero))ratio=g.DpiX/96f;
        u=Math.Max(0.70f,Math.Min(Math.Max(1,ratio),Math.Min((work.Height-75)/680f,(work.Width-38)/760f)));
        AutoScaleMode=AutoScaleMode.None;ClientSize=new Size(S(760),S(680));
        FormBorderStyle=FormBorderStyle.FixedSingle;MaximizeBox=false;StartPosition=FormStartPosition.CenterScreen;
        BackColor=Color.FromArgb(246,249,249);Text="门前  ·  主屏连接检查 2.0";DoubleBuffered=true;
        LabelAt("主屏连接检查   2.0",26,25,16,435,42,dark,true);
        time=LabelAt("等你开始",15,484,20,249,35,teal,true);time.TextAlign=ContentAlignment.MiddleRight;
        LabelAt("请让笔记本靠近主屏。先点「开始记录」，再用 Windows 的 Wi-Fi 菜单连接 IPC_ 开头的热点。",15,25,60,720,25,quiet,false);
        LabelAt("连上后等 30 秒，点「标记准备按铃」，再去按门铃。回来选主屏表现，最后结束记录。",15,25,86,720,25,quiet,false);
        Panel rail=Put(new Panel{BackColor=Color.FromArgb(211,227,224)},28,124,704,4);
        bar=new Panel{BackColor=teal};rail.Controls.Add(bar);bar.SetBounds(0,0,0,S(4));
        for(int i=0;i<3;i++){
            int x=28+i*239;
            var panel=Put(new Panel{BackColor=Color.White},x,142,226,75);
            var h=LabelAt(new[]{"01   无线关联","02   安全协商","03   IPv4 地址"}[i],14,x+14,149,200,25,quiet,false);
            h.BackColor=Color.White;panel.Controls.Add(h);h.Location=new Point(S(14),S(7));
            stages[i]=LabelAt("等待记录",18,x+13,173,205,34,dark,true);
            stages[i].BackColor=Color.White;panel.Controls.Add(stages[i]);stages[i].Location=new Point(S(13),S(31));
        }
        heading=LabelAt("准备好后，进行一次连接测试",20,25,228,710,32,dark,true);
        help=LabelAt("即使显示无 Internet 也请保持连接。工具不会修改网络设置，不会读取或保存密码。",14,26,260,711,36,quiet,false);
        box=Put(new TextBox(),29,301,704,205);
        box.Multiline=true;box.AutoSize=false;box.ReadOnly=true;box.BorderStyle=BorderStyle.None;
        box.Font=F(15,false);box.ForeColor=dark;box.BackColor=Color.White;box.ScrollBars=ScrollBars.Vertical;
        box.Height=S(205);box.Text="\r\n  这里会显示笔记本的完整 IPv4 地址、子网掩码和默认网关。\r\n\r\n  标记只记下时间，不会远程触发门铃。请在现场确认主屏是否出现实时画面。\r\n  报告含完整热点名称和地址。请勿公开发布。";
        mark=Btn("标记准备按铃",28,271,false);mark.Top=S(520);
        LabelAt("主屏实测",15,317,521,105,40,quiet,true);
        screen=Put(new ComboBox(),427,526,305,35);screen.Font=F(16,false);
        screen.DropDownStyle=ComboBoxStyle.DropDownList;
        screen.Items.AddRange(new object[]{"未确认","有实时画面","有画面但卡顿","响铃但无画面","主屏无响应","其他或不确定"});
        screen.SelectedIndex=0;mark.Enabled=screen.Enabled=false;
        screen.SelectedIndexChanged+=(s,e)=>{
            if(capture==null)return;
            capture.State.ScreenResult=screen.Text;Display(capture.State,capture.Sec,false);
        };
        mark.Click+=(s,e)=>{
            if(capture==null)return;
            try{capture.Update(true);}catch(Exception){capture.State.Partial=true;}
            capture.State.Mark(capture.Sec);Display(capture.State,capture.Sec,false);
        };
        go=Btn("开始记录",28,271,true);copy=Btn("复制报告",312,202,false);open=Btn("打开报告",527,205,false);
        foot=LabelAt("仅在本机处理   ·   记录上限 10 分钟   ·   不需要管理员权限",13,26,631,706,36,quiet,false);
        copy.Enabled=open.Enabled=false;
        go.Click+=(s,e)=>{if(capture==null)Begin();else Finish();};
        copy.Click+=(s,e)=>{try{Clipboard.SetText(box.Text);foot.Text="报告已复制，可以直接粘贴。"+Saved();}catch(Exception){foot.Text="复制失败。可在报告框内按 Ctrl+A、Ctrl+C。";}};
        open.Click+=(s,e)=>{try{Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"notepad.exe"),"\""+path+"\""){UseShellExecute=false});}
           catch(Exception){foot.Text="无法启动记事本。请点「复制报告」。";}};
        timer.Interval=500;timer.Tick+=(s,e)=>TickNow();
        FormClosing+=(s,e)=>{if(capture!=null)Finish();};
        FormClosed+=(s,e)=>{timer.Stop();timer.Dispose();if(capture!=null)capture.Dispose();};
        Shown+=(s,e)=>go.Focus();
    }
    string Saved(){return path==""?"未写入文件，请复制报告或截图。":"已保存到"+where+"  ·  "+Path.GetFileName(path);}
    void Begin(){
        go.Enabled=false;copy.Enabled=open.Enabled=false;path="";where="";
        try{
            screen.SelectedIndex=0;capture=new Capture();timer.Start();go.Text="结束并生成报告";
            foot.Text="现在请从系统任务栏打开 Wi-Fi 列表，手动连接主屏热点。只需尝试一次。";
            Display(capture.State,capture.Sec,false);
        }catch(Exception){heading.Text="本机无法开始记录";help.Text="请检查 Windows 无线网卡是否可用。";if(capture!=null)capture.Dispose();capture=null;}
        finally{go.Enabled=true;}
    }
    void TickNow(){
        if(capture==null)return;
        try{
            capture.Update(false);
            if(capture.Sec>=Limit){Finish();return;}
            Display(capture.State,capture.Sec,false);
        }catch(Exception){timer.Stop();foot.Text="采集暂停，请点「结束并生成报告」。";}
    }
    void Finish(){
        timer.Stop();Capture c=capture;capture=null;if(c==null)return;
        try{
            try{c.Update(true);}catch(Exception){c.State.Partial=true;}
            Display(c.State,c.Sec,true);
            path=Output.Write(dir,box.Text,out where);foot.Text=Saved();
        }finally{
            c.Dispose();go.Text="重新记录";copy.Enabled=true;open.Enabled=path.Length>0;
        }
    }
    internal void Display(Tracker tr,int sec,bool done){
        Result r=tr.Build(sec);stages[0].Text=r.Link;stages[1].Text=r.Security;stages[2].Text=r.Ip;
        foreach(Label l in stages)l.ForeColor=l.Text=="失败"?amber:l.Text.StartsWith("已")||l.Text=="DHCP 地址"?teal:dark;
        heading.Text=r.Heading;heading.ForeColor=r.Good?teal:done?amber:dark;help.Text=r.Advice;
        mark.Enabled=!done&&!tr.Conflict&&tr.MarkAt<0&&tr.Active!=Guid.Empty;
        mark.Text=tr.MarkAt<0?"标记准备按铃":"已标记   +"+Tracker.Time(tr.MarkAt);
        screen.Enabled=!done&&tr.EverUp;
        if(preview&&screen.Items.Contains(tr.ScreenResult))screen.SelectedItem=tr.ScreenResult;
        if(!done&&tr.MarkAt>=0){
            foot.Text="观察主屏后选择实测结果，再点「结束并生成报告」。请让笔记本保持唤醒。";
            help.Text=tr.Continuity(sec)+"。标记只记录准备时间，画面由你确认。";
        }else if(!done&&mark.Enabled){
            foot.Text="已连上。等约 30 秒再点「标记准备按铃」，然后按一次实体门铃。";
        }
        if(done&&tr.MarkAt>=0)help.Text=tr.Continuity(sec)+"。主屏实测（手选）为「"+tr.ScreenResult+"」。";
        string result=r.Summary;
        if(done&&tr.Locked==""&&(tr.NativeOk||tr.JournalOk))help.Text="本次未捕获目标连接。请确认先开始记录，再通过 Windows 选择 IPC_ 开头的热点。";
        if(done&&(r.Heading.Contains("等待地址")||r.Heading.Contains("网络事件")))help.Text="本次未观察到完整结果。请保留报告，并附上 Windows 的提示文字。";
        if(box.Text!=result){box.Text=result;box.SelectionStart=0;box.ScrollToCaret();}
        time.Text=done?"记录完成  ·  "+Tracker.Time(sec):"记录中  ·  剩余 "+Tracker.Time(Math.Max(0,Limit-sec));
        if(preview)time.Text="模拟样例  ·  非现场结果";
        bar.Width=S(done?704:704*Math.Min(sec,Limit)/Limit);
        if(preview){go.Text="重新记录";foot.Text="测试数据  ·  未访问真实门铃";copy.Enabled=open.Enabled=true;}
    }
}

public static class Program {
    [DllImport("user32.dll")]static extern bool SetProcessDPIAware();
    [STAThread]
    public static void Main(string[] args){
        SetProcessDPIAware();Run(AppDomain.CurrentDomain.BaseDirectory);
    }
    public static void Run(string directory){
        Application.EnableVisualStyles();
        using(CheckForm form=new CheckForm(directory,false))Application.Run(form);
    }
}
}
'@
    Add-Type -TypeDefinition $ipcSource -Language CSharp -ReferencedAssemblies @(
        'System.dll', 'System.Core.dll', 'System.Xml.dll', 'System.Drawing.dll', 'System.Windows.Forms.dll'
    )
}
[BellCheck.Program]::Run($PSScriptRoot)
