using System.Net;
using System.Net.Sockets;
using System.Text;

// 测试用的 SOCKS5 代理：账号 test / 密码 test，自己直接连出去（不经过任何上游）。
// 只给开发和自测用，不是产品的一部分。用法：dotnet run --project tools/testproxy -- 1080

var port = args.Length > 0 && int.TryParse(args[0], out var p) ? p : 1080;
const string User = "test";
const string Pass = "test";

var listener = new TcpListener(IPAddress.Loopback, port);
listener.Start();
Console.WriteLine($"测试代理已启动：socks5://{User}:{Pass}@127.0.0.1:{port}");

while (true)
{
    var client = await listener.AcceptTcpClientAsync();
    _ = Task.Run(() => HandleAsync(client));
}

static async Task HandleAsync(TcpClient client)
{
    using (client)
    {
        try
        {
            var stream = client.GetStream();

            // 1) 问候
            var head = new byte[2];
            await ReadExactAsync(stream, head);
            if (head[0] != 5) return;

            var methods = new byte[head[1]];
            await ReadExactAsync(stream, methods);
            if (!methods.Contains((byte)2)) return;

            await stream.WriteAsync(new byte[] { 5, 2 });

            // 2) 认证
            var ver = new byte[1];
            await ReadExactAsync(stream, ver);
            var ulen = new byte[1];
            await ReadExactAsync(stream, ulen);
            var user = new byte[ulen[0]];
            await ReadExactAsync(stream, user);
            var plen = new byte[1];
            await ReadExactAsync(stream, plen);
            var pass = new byte[plen[0]];
            await ReadExactAsync(stream, pass);

            if (Encoding.UTF8.GetString(user) != "test" || Encoding.UTF8.GetString(pass) != "test")
            {
                await stream.WriteAsync(new byte[] { 1, 1 });
                return;
            }

            await stream.WriteAsync(new byte[] { 1, 0 });

            // 3) CONNECT
            var req = new byte[4];
            await ReadExactAsync(stream, req);
            if (req[1] != 1) return;

            string host;
            if (req[3] == 3)
            {
                var len = new byte[1];
                await ReadExactAsync(stream, len);
                var name = new byte[len[0]];
                await ReadExactAsync(stream, name);
                host = Encoding.ASCII.GetString(name);
            }
            else if (req[3] == 1)
            {
                var ip = new byte[4];
                await ReadExactAsync(stream, ip);
                host = new IPAddress(ip).ToString();
            }
            else
            {
                return;
            }

            var portBytes = new byte[2];
            await ReadExactAsync(stream, portBytes);
            var targetPort = (portBytes[0] << 8) | portBytes[1];

            using var upstream = new TcpClient();
            try
            {
                await upstream.ConnectAsync(host, targetPort);
            }
            catch
            {
                await stream.WriteAsync(new byte[] { 5, 5, 0, 1, 0, 0, 0, 0, 0, 0 });
                return;
            }

            await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 });

            var up = upstream.GetStream();
            var a = PumpAsync(stream, up);
            var b = PumpAsync(up, stream);
            await Task.WhenAny(a, b);
        }
        catch
        {
            // 测试代理：出错就关掉这条连接
        }
    }
}

static async Task PumpAsync(Stream from, Stream to)
{
    var buffer = new byte[16 * 1024];
    try
    {
        while (true)
        {
            var n = await from.ReadAsync(buffer);
            if (n == 0) break;
            await to.WriteAsync(buffer.AsMemory(0, n));
        }
    }
    catch
    {
        // 对端关了就算了
    }
}

static async Task ReadExactAsync(Stream stream, byte[] buffer)
{
    var read = 0;
    while (read < buffer.Length)
    {
        var n = await stream.ReadAsync(buffer.AsMemory(read));
        if (n == 0) throw new IOException("对端提前断开");
        read += n;
    }
}
