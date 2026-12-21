# Qtftp完善功能版

## 1. 概述

本项目由开源代码 Qtftp（qtproject/qtftp，基线提交 `75b21b0`）修改而来，是在原开源版本基础上完善功能后的版本，用于 Qt 5.15.2 MSVC2015 x64 静态库 `Qt5Ftp(d).lib`。

为满足采集软件 FTP 输入源的需求，对 `src/qftp/qftp.h`、`src/qftp/qftp.cpp` 做了以下三类修改，同时补充了若干下载稳定性和生命周期修复：

1. 修复 Qt 5.15 下多行响应解析的 `Using QCharRef with an index pointing outside the valid range of a QString` 警告。
2. 修复 FTP 中文目录、中文响应及中文文件名的乱码问题（UTF-8 优先、GBK 回退）。
3. 增加 FTPS 支持（显式 `AUTH TLS` / 隐式 TLS），被动数据通道支持 TLS 会话复用（SSL session reuse）。
4. 补充数据 socket 错误处理、30 秒无活动超时、析构回调隔离，解决下载偶发无响应和连续下载崩溃问题。

所有新增/修改代码均带详细中文注释；`qftp.h`、`qftp.cpp` 保存为 UTF-8 with BOM，避免 MSVC 编译中文注释乱码。

## 2. 改动文件

| 文件 | 说明 |
|---|---|
| `src/qftp/qftp.h` | 新增 `ConnectionMode` 枚举、`setSslConfiguration()`、`connectToHost()` 第三参数 |
| `src/qftp/qftp.cpp` | 全部实现改动（FTPS、编码、越界、错误处理、超时、析构） |
| `src/qftp/include/QtFtp/*` | 生成的模块头文件目录（`qftp.h`/`qurlinfo.h` 转发头及 `qtftpversion.h` 等） |
| `README.md` | 本文档（Qtftp完善功能版说明） |

## 3. `Using QCharRef with an index pointing outside the valid range of a QString` 警告修复

### 3.1 问题原因

`QFtpPI::readyRead()` 解析多行 FTP 响应时，原代码先定义一个空字符串，再直接按下标写入 4 个字符：

```cpp
QString endOfMultiLine;
endOfMultiLine[0] = '0' + replyCode[0];
endOfMultiLine[1] = '0' + replyCode[1];
endOfMultiLine[2] = '0' + replyCode[2];
endOfMultiLine[3] = QLatin1Char(' ');
```

Qt 4 允许 `QCharRef` 自动扩容，Qt 5 已废弃该行为并输出上述警告，未来版本会变成未定义行为（读到越界数据或直接崩溃）。

### 3.2 修改方案

修改位置：`QFtpPI::readyRead()`（`src/qftp/qftp.cpp` 约 1152 行）。

```cpp
QString endOfMultiLine(4, QLatin1Char(' ')); // 预先分配 4 个字符，再写入索引 0~3
endOfMultiLine[0] = '0' + replyCode[0];
...
```

性能与语义和原逻辑完全一致，仅消除越界写入与运行时警告。

## 4. 中文乱码修复

### 4.1 问题原因

- 原 `QFtpDTP::parseDir()` 使用 `QString::fromLatin1(buffer)` 解析 `LIST` 目录行，UTF-8/GBK 字节先被按 Latin-1 转成 Unicode（每个字节对应一个码点），中文文件名在 `QUrlInfo::name()` 里已经是错乱字符。
- 软件侧 `GatherDispatch::slot_listInfo()` 又对 `url.name()` 做了一次 `toLatin1()` → GBK 转码，对已经是乱码的字符串再做转换，无法恢复。
- 原 `QFtpPI::startNextCmd()` 使用 `commandSocket.write(currentCmd.toLatin1())` 发送命令，中文路径经 `QString::toLatin1()` 变成 `?`，服务器收到 `CWD ????` / `RETR ????`，导致中文目录/文件无法访问。
- `QFtpPI::readyRead()` 对服务器响应使用 `QString::fromLatin1()`，服务器返回的中文提示同样乱码。

### 4.2 修改方案

**（1）新增统一解码函数** `_q_decodeFtpText()`（`qftp.cpp` 约 522 行）：

```cpp
static QString _q_decodeFtpText(const QByteArray &bytes)
{
    QTextCodec *utf8Codec = QTextCodec::codecForName("UTF-8");
    QTextCodec::ConverterState state;
    const QString utf8Text = utf8Codec->toUnicode(bytes.constData(), bytes.size(), &state);
    if (state.invalidChars == 0)
        return utf8Text;                 // 合法 UTF-8 或纯 ASCII，直接采用
    QTextCodec *gbkCodec = QTextCodec::codecForName("GBK");
    return gbkCodec ? gbkCodec->toUnicode(bytes) : utf8Text; // 旧服务器回退 GBK
}
```

- 优先严格校验 UTF-8（通过 `ConverterState::invalidChars` 判断），FileZilla 等现代服务器默认返回 UTF-8 中文名称，能够正确解析。
- 非合法 UTF-8 时回退 GBK，兼容仍在用 GBK 编码目录名称的旧 FTP 服务器。
- 相比直接全局 `fromLatin1` → `fromUtf8` 的方式，保留了 GBK 兼容能力，且不会误伤纯 ASCII 和控制响应码。

**（2）目录解析与响应解码使用该函数**：

| 位置 | 原来 | 改为 |
|---|---|---|
| `QFtpDTP::parseDir()`（约 687 行） | `QString::fromLatin1(buffer).trimmed()` | `_q_decodeFtpText(buffer).trimmed()` |
| `QFtpDTP::socketReadyRead()` 目录错误文本（约 760 行） | `QString::fromLatin1(line)` | `_q_decodeFtpText(line)` |
| `QFtpPI::readyRead()` 响应首行（约 1136 行） | `QString::fromLatin1(readLine())` | `_q_decodeFtpText(readLine())` |
| `QFtpPI::readyRead()` 多行响应续行（约 1168 行） | `QString::fromLatin1(readLine())` | `_q_decodeFtpText(readLine())` |

**（3）控制命令按 UTF-8 发送**：

| 位置 | 原来 | 改为 |
|---|---|---|
| `QFtpPI::startNextCmd()`（约 1463 行） | `commandSocket.write(currentCmd.toLatin1())` | `commandSocket.write(currentCmd.toUtf8())` |
| `QFtpPI::processReply()` AUTH TLS（约 1231 行） | `commandSocket.write(currentCmd.toLatin1())` | `commandSocket.write(currentCmd.toUtf8())` |

影响命令：`CWD`、`LIST`、`RETR`、`STOR`、`SIZE`、`MKD`、`RMD`、`DELE`、`RNFR/RNTO` 等全部控制命令统一按 UTF-8 发出。纯 ASCII 协议命令（PASV/EPSV/TYPE/USER/PASS 等）行为不变。

**（4）软件侧配套改动（不属于 qtftp 目录，但使用时需保持一致）**：

- `WorkThreads/FtpWork/gatherdispatch.cpp`：`slot_listInfo()` 直接使用 `url.name()`，删除原先的 `codecForName("gbk")->toUnicode(url.name().toLatin1())` 二次转码。
- `WorkThreads/FtpWork/QFtpManager.cpp`：`ftp->get(remote, ...)` 直接传 Unicode 远端路径，不再 `QString::fromLatin1(remote.toLocal8Bit())`。
- 说明：若单独在其他工程使用本库，请确认调用方不要对 `url.name()` 再做一次 GBK/本地编码转换；文件名设置到本地路径时应直接使用 Qt `QString`。

## 5. FTPS（SSL/TLS）支持

### 5.1 公共接口（`qftp.h`）

```cpp
enum ConnectionMode {
    PlainText,     // 默认：普通明文 FTP，行为与修改前完全一致
    ExplicitTls,   // 显式 FTPS：先连接，读 220 响应后发送 AUTH TLS，再用 TLS 升级控制通道（常用端口 21）
    ImplicitTls    // 隐式 FTPS：TCP 建连后立即 TLS 握手（常用端口 990）
};

void setSslConfiguration(const QSslConfiguration &configuration);
int connectToHost(const QString &host, quint16 port = 21,
                  ConnectionMode mode = PlainText);
```

- `connectToHost()` 新增第三参数并带默认值 `PlainText`，原有 `connectToHost(host, port)` 调用源码无需修改。
- `setSslConfiguration()` 用于传入证书校验策略、CA 列表等；`qftp.h` 采用前置声明 `class QSslConfiguration;`，不增加头文件依赖。
- 原 `QFtp::login()` 在 FTPS 模式下会自动追加：

```cpp
cmds << QLatin1String("PBSZ 0\r\n");  // TLS 下缓冲区大小必须为 0
cmds << QLatin1String("PROT P\r\n");  // 要求数据通道 Private（加密）
```

### 5.2 控制通道

- `QFtpPI::commandSocket` 由 `QTcpSocket` 改为 `QSslSocket`（`qftp.h` 私有实现中，明文模式下行为与原来一致）。
- `QFtpPI::connectToHost(host, port, mode)`（约 935 行）：
  - 重置上一次连接的协议状态（`state`、`abortState`、`currentCmd`、`pendingCommands`、等待标记等）。
  - FTPS 模式下强制打开 Qt 默认关闭的两个 SSL 选项，保证控制连接握手后生成可复用会话：

    ```cpp
    configuration.setSslOption(QSsl::SslOptionDisableSessionSharing, false);
    configuration.setSslOption(QSsl::SslOptionDisableSessionPersistence, false);
    ```

  - `ImplicitTls` 调用 `commandSocket.connectToHostEncrypted(host, port)`；其余调用 `connectToHost()`。
- 连接状态机新增 `State::Encrypting`：
  - **隐式 FTPS**：`connected()` 只完成了 TCP，暂不发送 `Connected`；等 `encrypted()` 槽（约 1040 行）收到 TLS 握手完成后再发出 `Connected`，随后正常处理服务器 `220` 欢迎响应。
  - **显式 FTPS**：`processReply()` 收到 `220` 且尚未加密时，写入 `AUTH TLS\r\n` 并进入 `Waiting`；收到 `234` 后清空 `currentCmd`、切入 `Encrypting` 并调用 `commandSocket.startClientEncryption()`；握手完成后在 `encrypted()` 中直接以 `finished("Connected to host ...")` 完成 `ConnectToHost` 命令（AUTH TLS 升级后服务器不会再发 220）。
- 登录完成后 `PBSZ 0`、`PROT P` 随 `USER/PASS` 一起作为登录命令队列顺序发送，`Login` 命令完成时三者均已成功。

### 5.3 被动数据通道与 TLS 会话复用

服务器（如 FileZilla Server）通常要求 FTPS 被动数据连接复用控制连接的 TLS 会话，否则拒绝数据连接。修改如下：

- `QFtpDTP::connectToHost(host, port, useEncryption, sslConfiguration, sslPeerName)`（约 335 行）：
  - `useEncryption` 为真时创建 `QSslSocket` 代替 `QTcpSocket`，复制控制连接的 `QSslConfiguration`（其中包含会话票据，`SslOptionDisableSessionSharing/DisableSessionPersistence` 已开启），并设置证书校验主机名 `setPeerVerifyName(sslPeerName)`。
  - 连接使用 `QSslSocket::connectToHostEncrypted(host, port)`，由 Qt 在 TCP 建连后自动执行 TLS 握手并使用配置中的会话。
  - `socketConnected()`（约 709 行）在加密模式下检查 `sslSocket->isEncrypted()`，TCP 已连但 TLS 尚未完成时直接返回；`encrypted()` 信号再次进入该槽后才发出 `CsConnected`，从而保证收到 `150` 后才发送传输命令。
- `QFtpPI::processReply()` 处理 `227 PASV` / `229 EPSV` 响应时：
  - 校验地址/端口格式及范围（`1..65535`），无效时直接报错，不再静默卡死。
  - 数据连接主机统一使用控制连接对端地址 `commandSocket.peerAddress()`，避免 PASV 返回 NAT 内网地址导致连接失败。
  - 将 `commandSocket.isEncrypted()`、控制连接的 `sslConfiguration()` 和 `peerName()` 传入 `dtp.connectToHost(...)`，实现加密数据通道及 TLS 会话复用。
- **主动 FTPS 限制**：当前实现只支持被动模式 FTPS（TLS session reuse 需要被动数据连接），`startNextCmd()` 中若检测到已加密控制连接仍要发送 `PORT/EPRT`，立即返回错误 `FTPS data connections require passive transfer mode`，不会进入不可完成的监听等待。采集软件界面已对 FTPS 固定使用被动模式。

### 5.4 SSL 证书校验说明

`QtFtp` 本身不强行修改调用方的校验策略，由调用方通过 `setSslConfiguration()` 配置。采集软件与现有 HTTP 输入保持一致，在初始化时设置：

```cpp
QSslConfiguration sslConfiguration = QSslConfiguration::defaultConfiguration();
sslConfiguration.setPeerVerifyMode(QSslSocket::VerifyNone); // 兼容现场自签名证书
m_ftp->setSslConfiguration(sslConfiguration);
```

如需严格校验证书，可去掉 `VerifyNone` 并配置 CA 列表或使用默认系统 CA。

## 6. 下载无响应与稳定性修复

这部分虽不属于三类需求，但同样改在本第三方库中，记录如下：

| 问题 | 原因 | 修复 |
|---|---|---|
| 下载偶发无响应 | `QFtpDTP::socketError()` 只处理 `HostNotFound`/`ConnectionRefused`，其他 socket 错误（TLS 握手失败、连接被重置等）被忽略，`waitForDtpToConnect` 一直为 true，状态机永久等待 | `socketError()` 处理除正常 `RemoteHostClosedError` 外的所有错误并上报 `CsConnectionRefused`；`QFtpPI::dtpConnectState()` 清除等待标记、清理错误并结束命令，不再继续 `startNextCmd()` |
| 数据连接提前关闭卡死 | `socketConnectionClosed()` 无条件发出 `CsClosed`，或未处理尚未完成建连的关闭 | 区分是否已完成建连：未建连且未报错时以 `CsConnectionRefused` 上报；关闭前先读净 TLS 解密缓冲区尾部数据；已报错时不重复发 `CsClosed` |
| 服务器长时间不返回任何响应 | 无超时机制 | 新增单次 `QTimer operationTimer`（30 秒），控制响应、命令发送、数据连接建立、数据读写均会调用 `restartOperationTimer()` 续期；超时后 `operationTimeout()` 上报 `FTP operation timed out` 并 abort 控制与数据 socket，使命令以 `error=true` 结束 |
| 控制连接异常断开不结束命令 | `QFtpPI::error()` 只处理 3 种错误，`connectionClosed()` 只改状态 | `error()` 统一映射所有 socket 错误（HostNotFound / ConnectionRefused / RemoteHostClosed / 其他为 UnknownError + `errorString()`），有活动命令时发出 error；支持 QUIT 的正常断开；`connectionClosed()` 在非 QUIT 且仍在执行命令时补充上报 |
| 连续下载/析构崩溃 | `QFtpPI` 成员逆序析构时，`currentCmd` 等字符串先被销毁，数据 socket 析构触发 `disconnected` 回调仍在访问 `pi->currentCommand()`，导致越界/崩溃 | 新增 `QFtpPI::~QFtpPI()` 与 `QFtpDTP::shutdown()`：析构时先停止计时器，断开控制 socket/DTP 的信号连接，关闭数据 socket 与主动监听器，最后 abort 控制 socket，确保所有回调在成员销毁前结束 |
| 主动模式数据 socket 空指针风险 | `listener.nextPendingConnection()` 可能返回空 | `setupSocket()` 判空保护并重置本次连接状态 |

## 7. 兼容性说明

- 默认 `ConnectionMode = PlainText`，未显式指定模式时与原版 QtFtp 行为一致；原有头文件、信号槽、方法签名均保留（`connectToHost(host, port)` 通过默认参数兼容）。
- `QFtpPI::commandSocket` 改为 `QSslSocket` 后仍继承 `QTcpSocket`，明文模式下不触发任何 TLS 流程。
- 中文处理不再依赖 `toLatin1/fromLatin1` 做无损转换；若旧服务器使用非 UTF-8 且非 GBK 的编码，需自行扩展 `_q_decodeFtpText()` 的回退编码。
- `src/qftp/include/QtFtp` 下的转发头 `qftp.h` 指向源码目录头文件，构建时需保证 `include/QtFtp` 在包含路径中，或继续使用部署副本 `x64/3rdCode/dest/ftp/include/qftp.h`。

## 8. 构建与部署（本工程实际方式）

本工程未使用 `qmake`/`qt_module`，采用手工 `moc + cl + lib` 生成静态库：

```bat
moc src\qftp\qftp.h   -o build\qtftp2\moc_qftp.cpp
moc src\qftp\qftp.cpp -o build\qtftp2\qftp.moc
cl /MDd /EHsc /DUNICODE /D_UNICODE /DQT_NETWORK_LIB /DQT_CORE_LIB ^
   /I build\qtftp2 /I src\qftp /I src\qftp\include ^
   /I %QTDIR%\include /I %QTDIR%\include\QtCore /I %QTDIR%\include\QtNetwork ^
   /c src\qftp\qftp.cpp /Fo build\qtftp2\debug\qftp.obj
cl ... /c src\qftp\qurlinfo.cpp /Fo build\qtftp2\debug\qurlinfo.obj
lib /OUT:build\qtftp2\debug\Qt5Ftpd.lib qftp.obj qurlinfo.obj
```

Release 使用 `/MD /O2 /DNDEBUG` 同理生成 `Qt5Ftp.lib`。

部署位置（已同步）：

- `libs3rd/Qt5Ftp.lib`、`libs3rd/Qt5Ftpd.lib`
- `x64/3rdCode/dest/ftp/lib/{Qt5Ftp,Qt5Ftpd}.lib`、`x64/3rdCode/dest/ftp/include/qftp.h`
- `MsgManager/include/QtFtp/qftp.h`（FtpWork 实际引用的公共头）
- `x64/3rdCode/build/qtftp2/` 构建中间产物

注意：QtFtp 是**静态库**，没有独立的 `Qt5Ftp.dll`；代码会链接进 `FtpWork` 插件，因此修改后必须重新编译 `FtpWork` 并部署 `FtpWork(d).dll` 才会在采集中生效。

## 9. 使用示例

```cpp
QFtp ftp;
QSslConfiguration sslConf = QSslConfiguration::defaultConfiguration();
sslConf.setPeerVerifyMode(QSslSocket::VerifyNone); // 兼容自签名证书
ftp.setSslConfiguration(sslConf);
ftp.setTransferMode(QFtp::Passive);                // FTPS 必须为被动模式

// 普通 FTP
// ftp.connectToHost(host, 21);
// 显式 FTPS
ftp.connectToHost(host, 21, QFtp::ExplicitTls);
// 隐式 FTPS
// ftp.connectToHost(host, 990, QFtp::ImplicitTls);

ftp.login(user, password); // FTPS 自动追加 PBSZ 0 / PROT P
```

采集软件中的协议对应关系：`FTPJob::protocol` / `St_GatherTaskInfo::protocol` 为 `0-FTP、1-SFTP、2-SCP、3-显式FTPS、4-隐式FTPS`，`3/4` 时自动调用上述接口并固定被动模式。

## 10. 验证记录

- Qt 5.15.2 MSVC2015 x64 Debug/Release 编译通过，无中文乱码；`FtpWork`、`CreateTask` Debug/Release 编译通过。
- 对 `192.168.0.67`（FileZilla Server 0.9.60 中文版）实测：
  - 普通 FTP（21）、显式 FTPS（21）、隐式 FTPS（990）登录、`LIST`、连续下载普通英文文件均成功，SHA-256 一致。
  - 服务端强制校验会话复用，FTPS 每次数据连接均为 `REUSED=1`。
  - 真实中文文件名 `中文测试文件_采集.bin` 在三种协议下均保持正确本地中文文件名与内容哈希，未再出现 QCharRef 警告。
  - UTF-8 与 GBK 目录行解析单元测试均通过。
  - 模拟服务端不响应时约 30 秒返回 `FTP operation timed out`，不再无限等待。
