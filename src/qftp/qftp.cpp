/****************************************************************************
**
** Copyright (C) 2012 Digia Plc and/or its subsidiary(-ies).
** Contact: http://www.qt-project.org/legal
**
** This file is part of the QtNetwork module of the Qt Toolkit.
**
** $QT_BEGIN_LICENSE:LGPL$
** Commercial License Usage
** Licensees holding valid commercial Qt licenses may use this file in
** accordance with the commercial license agreement provided with the
** Software or, alternatively, in accordance with the terms contained in
** a written agreement between you and Digia.  For licensing terms and
** conditions see http://qt.digia.com/licensing.  For further information
** use the contact form at http://qt.digia.com/contact-us.
**
** GNU Lesser General Public License Usage
** Alternatively, this file may be used under the terms of the GNU Lesser
** General Public License version 2.1 as published by the Free Software
** Foundation and appearing in the file LICENSE.LGPL included in the
** packaging of this file.  Please review the following information to
** ensure the GNU Lesser General Public License version 2.1 requirements
** will be met: http://www.gnu.org/licenses/old-licenses/lgpl-2.1.html.
**
** In addition, as a special exception, Digia gives you certain additional
** rights.  These rights are described in the Digia Qt LGPL Exception
** version 1.1, included in the file LGPL_EXCEPTION.txt in this package.
**
** GNU General Public License Usage
** Alternatively, this file may be used under the terms of the GNU
** General Public License version 3.0 as published by the Free Software
** Foundation and appearing in the file LICENSE.GPL included in the
** packaging of this file.  Please review the following information to
** ensure the GNU General Public License version 3.0 requirements will be
** met: http://www.gnu.org/copyleft/gpl.html.
**
**
** $QT_END_LICENSE$
**
****************************************************************************/

//#define QFTPPI_DEBUG
//#define QFTPDTP_DEBUG

#include "qftp.h"
#include "qabstractsocket.h"

#ifndef QT_NO_FTP

#include "qcoreapplication.h"
#include "qtcpsocket.h"
#include "qsslsocket.h" // 引入 QSslSocket，用于实现 FTPS 控制连接和被动数据连接的 TLS 加密。
#include "qsslconfiguration.h" // 引入 SSL 配置类，用于传递证书校验参数及控制连接的 TLS 会话。
#include "qurlinfo.h"
#include "qstringlist.h"
#include "qregexp.h"
#include "qtimer.h"
#include "qfileinfo.h"
#include "qhash.h"
#include "qtcpserver.h"
#include "qlocale.h"
#include "qtextcodec.h" // 引入文本编解码器，用于优先解析UTF-8目录名称并在旧GBK服务器上执行兼容回退。

QT_BEGIN_NAMESPACE

class QFtpPI;

/*
    The QFtpDTP (DTP = Data Transfer Process) controls all client side
    data transfer between the client and server.
*/
class QFtpDTP : public QObject
{
    Q_OBJECT

public:
    enum ConnectState {
        CsHostFound,
        CsConnected,
        CsClosed,
        CsHostNotFound,
        CsConnectionRefused
    };

    QFtpDTP(QFtpPI *p, QObject *parent = 0);

    void setData(QByteArray *);
    void setDevice(QIODevice *);
    void writeData();
    void setBytesTotal(qint64 bytes);

    bool hasError() const;
    QString errorMessage() const;
    void clearError();

    void connectToHost(const QString &host, quint16 port, bool useEncryption, // 发起被动数据连接，并由 useEncryption 决定是否执行 TLS 握手。
                       const QSslConfiguration &sslConfiguration, // 接收控制连接的 SSL 配置及会话，保证数据连接能够复用同一会话。
                       const QString &sslPeerName); // 保留原始服务器名称，避免使用 PASV 地址连接后证书主机名校验失败。
    int setupListener(const QHostAddress &address);
    void waitForConnection();

    QTcpSocket::SocketState state() const;
    qint64 bytesAvailable() const;
    qint64 read(char *data, qint64 maxlen);
    QByteArray readAll();

    void abortConnection();
    void shutdown(); // 在协议对象析构前断开数据socket回调并关闭连接，防止成员销毁后仍响应断开信号

    static bool parseDir(const QByteArray &buffer, const QString &userName, QUrlInfo *info);

signals:
    void listInfo(const QUrlInfo&);
    void readyRead();
    void dataTransferProgress(qint64, qint64);

    void connectState(int);
    void activity(); // 数据连接发生连接、读写或关闭活动时发出，用于刷新无活动超时计时器。

private slots:
    void socketConnected();
    void socketReadyRead();
    void socketError(QAbstractSocket::SocketError);
    void socketConnectionClosed();
    void socketBytesWritten(qint64);
    void setupSocket();

    void dataReadyRead();

private:
    void clearData();

    QTcpSocket *socket;
    QTcpServer listener;

    QFtpPI *pi;
    QString err;
    qint64 bytesDone;
    qint64 bytesTotal;
    bool callWriteData;
    bool encryptionEnabled; // 标记当前被动数据连接是否需要在 TCP 建连后继续完成 TLS 握手。
    bool connectionEstablished; // 标记数据连接是否已完成必要的加密握手，用于区分正常关闭和建连失败。
    bool errorReported; // 标记数据连接错误是否已经上报，防止 error 与 disconnected 信号重复结束命令。

    // If is_ba is true, ba is used; ba is never 0.
    // Otherwise dev is used; dev can be 0 or not.
    union {
        QByteArray *ba;
        QIODevice *dev;
    } data;
    bool is_ba;

    QByteArray bytesFromSocket;
};

/**********************************************************************
 *
 * QFtpPI - Protocol Interpreter
 *
 *********************************************************************/

class QFtpPI : public QObject
{
    Q_OBJECT

public:
    QFtpPI(QObject *parent = 0);
    ~QFtpPI(); // 显式控制析构顺序，确保命令字符串等成员销毁前所有socket回调均已停止

    void connectToHost(const QString &host, quint16 port, QFtp::ConnectionMode mode); // 按明文、显式 TLS 或隐式 TLS 模式建立控制连接。
    void setSslConfiguration(const QSslConfiguration &configuration) // 接收外部 SSL 配置，在控制连接握手前应用证书和校验设置。
        { commandSocket.setSslConfiguration(configuration); } // 将配置写入控制 socket，后续数据连接会从该 socket 复制配置及 TLS 会话。
    bool sendCommands(const QStringList &cmds);
    bool sendCommand(const QString &cmd)
        { return sendCommands(QStringList(cmd)); }

    void clearPendingCommands();
    void abort();

    QString currentCommand() const
        { return currentCmd; }

    bool rawCommand;
    bool transferConnectionExtended;

    QFtpDTP dtp; // the PI has a DTP which is not the design of RFC 959, but it
                 // makes the design simpler this way
signals:
    void connectState(int);
    void finished(const QString&);
    void error(int, const QString&);
    void rawFtpReply(int, const QString&);

private slots:
    void hostFound();
    void connected();
    void encrypted(); // 控制连接 TLS 握手完成时调用，继续隐式 FTPS 欢迎响应或显式 FTPS 连接完成流程。
    void connectionClosed();
    void delayedCloseFinished();
    void readyRead();
    void error(QAbstractSocket::SocketError);

    void dtpConnectState(int);
    void restartOperationTimer(); // 在命令或数据传输仍有活动时重新启动 30 秒无活动计时。
    void operationTimeout(); // 长时间无任何协议或数据活动时终止当前操作并向上层报告错误。

private:
    // the states are modelled after the generalized state diagram of RFC 959,
    // page 58
    enum State {
        Begin,
        Idle,
        Waiting,
        Success,
        Failure, // 保留原有失败状态，并增加逗号以便继续列出加密握手状态。
        Encrypting // 表示已收到 AUTH TLS 成功响应，正在等待控制连接 TLS 握手完成。
    };

    enum AbortState {
        None,
        AbortStarted,
        WaitForAbortToFinish
    };

    bool processReply();
    bool startNextCmd();

    QSslSocket commandSocket; // 控制连接统一使用 QSslSocket，明文模式下其行为与 QTcpSocket 一致，加密模式下负责 TLS。
    QTimer operationTimer; // 监控单次 FTP 操作的无活动时长，避免命令或下载永久处于等待状态。
    QFtp::ConnectionMode ftpConnectionMode; // 保存当前控制连接的安全模式，指导 AUTH TLS 和隐式握手流程。
    bool socketErrorReported; // 标记控制 socket 错误是否已经处理，避免断开信号造成重复错误通知。
    QString replyText;
    char replyCode[3];
    State state;
    AbortState abortState;
    QStringList pendingCommands;
    QString currentCmd;

    bool waitForDtpToConnect;
    bool waitForDtpToClose;

    QByteArray bytesFromSocket;

    friend class QFtpDTP;
};

/**********************************************************************
 *
 * QFtpCommand implemenatation
 *
 *********************************************************************/
class QFtpCommand
{
public:
    QFtpCommand(QFtp::Command cmd, QStringList raw, const QByteArray &ba);
    QFtpCommand(QFtp::Command cmd, QStringList raw, QIODevice *dev = 0);
    ~QFtpCommand();

    int id;
    QFtp::Command command;
    QStringList rawCmds;

    // If is_ba is true, ba is used; ba is never 0.
    // Otherwise dev is used; dev can be 0 or not.
    union {
        QByteArray *ba;
        QIODevice *dev;
    } data;
    bool is_ba;

    static QBasicAtomicInt idCounter;
};

QBasicAtomicInt QFtpCommand::idCounter = Q_BASIC_ATOMIC_INITIALIZER(1);

QFtpCommand::QFtpCommand(QFtp::Command cmd, QStringList raw, const QByteArray &ba)
    : command(cmd), rawCmds(raw), is_ba(true)
{
    id = idCounter.fetchAndAddRelaxed(1);
    data.ba = new QByteArray(ba);
}

QFtpCommand::QFtpCommand(QFtp::Command cmd, QStringList raw, QIODevice *dev)
    : command(cmd), rawCmds(raw), is_ba(false)
{
    id = idCounter.fetchAndAddRelaxed(1);
    data.dev = dev;
}

QFtpCommand::~QFtpCommand()
{
    if (is_ba)
        delete data.ba;
}

/**********************************************************************
 *
 * QFtpDTP implemenatation
 *
 *********************************************************************/
QFtpDTP::QFtpDTP(QFtpPI *p, QObject *parent) :
    QObject(parent),
    socket(0),
    listener(this),
    pi(p),
    callWriteData(false), // 保留原有上传写状态初始化，并为新增的数据连接状态字段补齐初始值。
    encryptionEnabled(false), // 默认使用明文数据连接，只有控制连接已启用 TLS 时才改为加密传输。
    connectionEstablished(false), // 初始尚未建立数据连接，防止被动连接提前关闭被误判为正常传输结束。
    errorReported(false) // 初始没有上报数据连接错误，允许第一次异常正常结束当前 FTP 命令。
{
    clearData();
    listener.setObjectName(QLatin1String("QFtpDTP active state server"));
    connect(&listener, SIGNAL(newConnection()), SLOT(setupSocket()));
}

void QFtpDTP::setData(QByteArray *ba)
{
    is_ba = true;
    data.ba = ba;
}

void QFtpDTP::setDevice(QIODevice *dev)
{
    is_ba = false;
    data.dev = dev;
}

void QFtpDTP::setBytesTotal(qint64 bytes)
{
    bytesTotal = bytes;
    bytesDone = 0;
    emit dataTransferProgress(bytesDone, bytesTotal);
}

void QFtpDTP::connectToHost(const QString &host, quint16 port, bool useEncryption, // 建立被动数据连接，并根据控制连接状态决定是否启用 TLS。
                            const QSslConfiguration &sslConfiguration, // 使用控制连接当前的 SSL 配置及会话，满足 FTPS 会话复用要求。
                            const QString &sslPeerName) // 使用原始服务器名称校验证书，而不是使用 PASV 返回或转换后的 IP 地址。
{
    bytesFromSocket.clear();
    err.clear(); // 清除上一次数据连接的错误文本，避免旧错误影响本次下载或目录列表传输。
    errorReported = false; // 重置错误上报标记，使本次连接的第一次异常能够正常通知协议状态机。
    connectionEstablished = false; // 新连接尚未完成 TCP/TLS 建连，提前关闭必须按连接失败处理。
    encryptionEnabled = useEncryption; // 记录是否启用 TLS，后续 connected 与 encrypted 信号据此决定何时开始传输命令。

    if (socket) {
        delete socket;
        socket = 0;
    }

    QSslSocket *sslSocket = 0; // 默认不创建 SSL socket，普通 FTP 仍沿用轻量的 QTcpSocket 数据通道。
    if (encryptionEnabled) { // FTPS 模式需要加密数据通道，进入 SSL socket 创建与配置分支。
        sslSocket = new QSslSocket(this); // 创建 TLS 数据 socket，并由当前 DTP 对象负责其生命周期。
        sslSocket->setSslConfiguration(sslConfiguration); // 复制控制连接的 SSL 配置及会话票据，请求服务器复用同一 TLS 会话。
        if (!sslPeerName.isEmpty()) // 仅在取得有效原始服务器名称时设置证书校验名称。
            sslSocket->setPeerVerifyName(sslPeerName); // 使用控制连接的主机名验证证书，防止数据连接 IP 与证书名称不一致。
        socket = sslSocket; // 将 SSL socket 保存到统一的数据 socket 指针，复用原有读写和关闭逻辑。
    } else { // 普通 FTP 不需要 TLS，继续创建原来的明文数据 socket。
        socket = new QTcpSocket(this); // 创建明文 TCP 数据连接，保持普通 FTP 的原有行为。
    } // 结束数据 socket 类型选择与初始化分支。
#ifndef QT_NO_BEARERMANAGEMENT
    //copy network session down to the socket
    socket->setProperty("_q_networksession", property("_q_networksession"));
#endif
    socket->setObjectName(QLatin1String("QFtpDTP Passive state socket"));
    connect(socket, SIGNAL(connected()), SLOT(socketConnected()));
    connect(socket, SIGNAL(readyRead()), SLOT(socketReadyRead()));
    connect(socket, SIGNAL(error(QAbstractSocket::SocketError)), SLOT(socketError(QAbstractSocket::SocketError)));
    connect(socket, SIGNAL(disconnected()), SLOT(socketConnectionClosed()));
    connect(socket, SIGNAL(bytesWritten(qint64)), SLOT(socketBytesWritten(qint64)));
    if (sslSocket) // 只有加密数据连接才需要额外监听 TLS 握手完成信号。
        connect(sslSocket, SIGNAL(encrypted()), SLOT(socketConnected())); // TLS 握手完成后复用统一入口，此时才允许发送 RETR、LIST 等传输命令。

    if (sslSocket) // 加密模式下使用同时完成 TCP 建连和 TLS 握手的连接接口。
        sslSocket->connectToHostEncrypted(host, port); // 连接 PASV/EPSV 指定的数据端口，并使用已复制的控制会话执行 TLS 握手。
    else // 明文模式下保持原来的普通 TCP 被动连接方式。
        socket->connectToHost(host, port); // 直接连接服务器提供的数据端口，不执行任何 SSL 握手。
}

int QFtpDTP::setupListener(const QHostAddress &address)
{
#ifndef QT_NO_BEARERMANAGEMENT
    //copy network session down to the socket
    listener.setProperty("_q_networksession", property("_q_networksession"));
#endif
    if (!listener.isListening() && !listener.listen(address, 0))
        return -1;
    return listener.serverPort();
}

void QFtpDTP::waitForConnection()
{
    // This function is only interesting in Active transfer mode; it works
    // around a limitation in QFtp's design by blocking, waiting for an
    // incoming connection. For the default Passive mode, it does nothing.
    if (listener.isListening())
        listener.waitForNewConnection();
}

QTcpSocket::SocketState QFtpDTP::state() const
{
    return socket ? socket->state() : QTcpSocket::UnconnectedState;
}

qint64 QFtpDTP::bytesAvailable() const
{
    if (!socket || socket->state() != QTcpSocket::ConnectedState)
        return (qint64) bytesFromSocket.size();
    return socket->bytesAvailable();
}

qint64 QFtpDTP::read(char *data, qint64 maxlen)
{
    qint64 read;
    if (socket && socket->state() == QTcpSocket::ConnectedState) {
        read = socket->read(data, maxlen);
    } else {
        read = qMin(maxlen, qint64(bytesFromSocket.size()));
        memcpy(data, bytesFromSocket.data(), read);
        bytesFromSocket.remove(0, read);
    }

    bytesDone += read;
    return read;
}

QByteArray QFtpDTP::readAll()
{
    QByteArray tmp;
    if (socket && socket->state() == QTcpSocket::ConnectedState) {
        tmp = socket->readAll();
        bytesDone += tmp.size();
    } else {
        tmp = bytesFromSocket;
        bytesFromSocket.clear();
    }
    return tmp;
}

void QFtpDTP::writeData()
{
    if (!socket)
        return;

    if (is_ba) {
#if defined(QFTPDTP_DEBUG)
        qDebug("QFtpDTP::writeData: write %d bytes", data.ba->size());
#endif
        if (data.ba->size() == 0)
            emit dataTransferProgress(0, bytesTotal);
        else
            socket->write(data.ba->data(), data.ba->size());

        socket->close();

        clearData();
    } else if (data.dev) {
        callWriteData = false;
        const qint64 blockSize = 16*1024;
        char buf[16*1024];
        qint64 read = data.dev->read(buf, blockSize);
#if defined(QFTPDTP_DEBUG)
        qDebug("QFtpDTP::writeData: write() of size %lli bytes", read);
#endif
        if (read > 0) {
            socket->write(buf, read);
        } else if (read == -1 || (!data.dev->isSequential() && data.dev->atEnd())) {
            // error or EOF
            if (bytesDone == 0 && socket->bytesToWrite() == 0)
                emit dataTransferProgress(0, bytesTotal);
            socket->close();
            clearData();
        }

        // do we continue uploading?
        callWriteData = data.dev != 0;
    }
}

void QFtpDTP::dataReadyRead()
{
    writeData();
}

inline bool QFtpDTP::hasError() const
{
    return !err.isNull();
}

inline QString QFtpDTP::errorMessage() const
{
    return err;
}

inline void QFtpDTP::clearError()
{
    err.clear();
}

void QFtpDTP::abortConnection()
{
#if defined(QFTPDTP_DEBUG)
    qDebug("QFtpDTP::abortConnection, bytesAvailable == %lli",
           socket ? socket->bytesAvailable() : (qint64) 0);
#endif
    callWriteData = false;
    clearData();

    if (socket)
        socket->abort();
}

void QFtpDTP::shutdown() // 提供专用于析构阶段的数据通道关闭入口，避免正常abort流程受到额外信号断连影响。
{ // 开始停止数据socket及监听器的全部回调活动。
    if (socket) // 析构前仍可能存在正在关闭的数据socket，需要先切断其与DTP槽函数的全部连接。
    { // 对已创建的数据socket执行信号隔离和立即关闭。
        disconnect(socket, 0, this, 0); // 禁止abort触发readyRead/disconnected后再次访问即将销毁的协议命令字符串。
        socket->abort(); // 立即释放底层连接，避免延迟关闭事件留到QFtp成员销毁之后。
    } // 数据socket已停止向DTP发送任何后续通知。
    listener.close(); // 同时停止主动模式监听器，确保析构后不会再接受新的数据连接。
} // 数据通道已安全关闭，可以继续销毁协议对象成员。

static QString _q_decodeFtpText(const QByteArray &bytes) // 将FTP服务器原始字节转换为Unicode，同时兼容现代UTF-8和旧GBK文件名。
{ // 开始按UTF-8有效性选择正确的目录或响应文本解码方式。
    QTextCodec *utf8Codec = QTextCodec::codecForName("UTF-8"); // 获取Qt内置UTF-8编解码器，用于处理FileZilla等现代服务器的中文文件名。
    QTextCodec::ConverterState state; // 保存解码过程中的非法字符数量，避免把含替换字符的误解析结果当成有效UTF-8。
    const QString utf8Text = utf8Codec->toUnicode(bytes.constData(), bytes.size(), &state); // 先严格尝试UTF-8解码，并记录字节序列是否合法。
    if (state.invalidChars == 0) // 完整字节序列均为合法UTF-8时直接采用，纯ASCII名称也会在此返回。
        return utf8Text; // 返回正确解码的UTF-8或ASCII文本，不再经过第二次编码转换。
    QTextCodec *gbkCodec = QTextCodec::codecForName("GBK"); // UTF-8序列无效时准备兼容仍使用GBK编码的旧FTP服务器。
    return gbkCodec ? gbkCodec->toUnicode(bytes) : utf8Text; // 优先按GBK恢复中文名称，极端缺少GBK编解码器时保留原UTF-8解析结果。
} // 结束FTP原始文本的UTF-8优先、GBK回退解码。

static void _q_fixupDateTime(QDateTime *dateTime)
{
    // Adjust for future tolerance.
    const int futureTolerance = 86400;
    if (dateTime->secsTo(QDateTime::currentDateTime()) < -futureTolerance) {
        QDate d = dateTime->date();
        d.setDate(d.year() - 1, d.month(), d.day());
        dateTime->setDate(d);
    }
}

static void _q_parseUnixDir(const QStringList &tokens, const QString &userName, QUrlInfo *info)
{
    // Unix style, 7 + 1 entries
    // -rw-r--r--    1 ftp      ftp      17358091 Aug 10  2004 qt-x11-free-3.3.3.tar.gz
    // drwxr-xr-x    3 ftp      ftp          4096 Apr 14  2000 compiled-examples
    // lrwxrwxrwx    1 ftp      ftp             9 Oct 29  2005 qtscape -> qtmozilla
    if (tokens.size() != 8)
        return;

    char first = tokens.at(1).at(0).toLatin1();
    if (first == 'd') {
        info->setDir(true);
        info->setFile(false);
        info->setSymLink(false);
    } else if (first == '-') {
        info->setDir(false);
        info->setFile(true);
        info->setSymLink(false);
    } else if (first == 'l') {
        info->setDir(true);
        info->setFile(false);
        info->setSymLink(true);
    }

    // Resolve filename
    QString name = tokens.at(7);
    if (info->isSymLink()) {
        int linkPos = name.indexOf(QLatin1String(" ->"));
        if (linkPos != -1)
            name.resize(linkPos);
    }
    info->setName(name);

    // Resolve owner & group
    info->setOwner(tokens.at(3));
    info->setGroup(tokens.at(4));

    // Resolve size
    info->setSize(tokens.at(5).toLongLong());

    QStringList formats;
    formats << QLatin1String("MMM dd  yyyy") << QLatin1String("MMM dd hh:mm") << QLatin1String("MMM  d  yyyy")
            << QLatin1String("MMM  d hh:mm") << QLatin1String("MMM  d yyyy") << QLatin1String("MMM dd yyyy");

    QString dateString = tokens.at(6);
    dateString[0] = dateString[0].toUpper();

    // Resolve the modification date by parsing all possible formats
    QDateTime dateTime;
    int n = 0;
#ifndef QT_NO_DATESTRING
    do {
        dateTime = QLocale::c().toDateTime(dateString, formats.at(n++));
    }  while (n < formats.size() && (!dateTime.isValid()));
#endif

    if (n == 2 || n == 4) {
        // Guess the year.
        dateTime.setDate(QDate(QDate::currentDate().year(),
                               dateTime.date().month(),
                               dateTime.date().day()));
        _q_fixupDateTime(&dateTime);
    }
    if (dateTime.isValid())
        info->setLastModified(dateTime);

    // Resolve permissions
    int permissions = 0;
    QString p = tokens.at(2);
    permissions |= (p[0] == QLatin1Char('r') ? QUrlInfo::ReadOwner : 0);
    permissions |= (p[1] == QLatin1Char('w') ? QUrlInfo::WriteOwner : 0);
    permissions |= (p[2] == QLatin1Char('x') ? QUrlInfo::ExeOwner : 0);
    permissions |= (p[3] == QLatin1Char('r') ? QUrlInfo::ReadGroup : 0);
    permissions |= (p[4] == QLatin1Char('w') ? QUrlInfo::WriteGroup : 0);
    permissions |= (p[5] == QLatin1Char('x') ? QUrlInfo::ExeGroup : 0);
    permissions |= (p[6] == QLatin1Char('r') ? QUrlInfo::ReadOther : 0);
    permissions |= (p[7] == QLatin1Char('w') ? QUrlInfo::WriteOther : 0);
    permissions |= (p[8] == QLatin1Char('x') ? QUrlInfo::ExeOther : 0);
    info->setPermissions(permissions);

    bool isOwner = info->owner() == userName;
    info->setReadable((permissions & QUrlInfo::ReadOther) || ((permissions & QUrlInfo::ReadOwner) && isOwner));
    info->setWritable((permissions & QUrlInfo::WriteOther) || ((permissions & QUrlInfo::WriteOwner) && isOwner));
}

static void _q_parseDosDir(const QStringList &tokens, const QString &userName, QUrlInfo *info)
{
    // DOS style, 3 + 1 entries
    // 01-16-02  11:14AM       <DIR>          epsgroup
    // 06-05-03  03:19PM                 1973 readme.txt
    if (tokens.size() != 4)
        return;

    Q_UNUSED(userName);

    QString name = tokens.at(3);
    info->setName(name);
    info->setSymLink(name.toLower().endsWith(QLatin1String(".lnk")));

    if (tokens.at(2) == QLatin1String("<DIR>")) {
        info->setFile(false);
        info->setDir(true);
    } else {
        info->setFile(true);
        info->setDir(false);
        info->setSize(tokens.at(2).toLongLong());
    }

    // Note: We cannot use QFileInfo; permissions are for the server-side
    // machine, and QFileInfo's behavior depends on the local platform.
    int permissions = QUrlInfo::ReadOwner | QUrlInfo::WriteOwner
                      | QUrlInfo::ReadGroup | QUrlInfo::WriteGroup
                      | QUrlInfo::ReadOther | QUrlInfo::WriteOther;
    QString ext;
    int extIndex = name.lastIndexOf(QLatin1Char('.'));
    if (extIndex != -1)
        ext = name.mid(extIndex + 1);
    if (ext == QLatin1String("exe") || ext == QLatin1String("bat") || ext == QLatin1String("com"))
        permissions |= QUrlInfo::ExeOwner | QUrlInfo::ExeGroup | QUrlInfo::ExeOther;
    info->setPermissions(permissions);

    info->setReadable(true);
    info->setWritable(info->isFile());

    QDateTime dateTime;
#ifndef QT_NO_DATESTRING
    dateTime = QLocale::c().toDateTime(tokens.at(1), QLatin1String("MM-dd-yy  hh:mmAP"));
    if (dateTime.date().year() < 1971) {
        dateTime.setDate(QDate(dateTime.date().year() + 100,
                               dateTime.date().month(),
                               dateTime.date().day()));
    }
#endif

    info->setLastModified(dateTime);

}

bool QFtpDTP::parseDir(const QByteArray &buffer, const QString &userName, QUrlInfo *info)
{
    if (buffer.isEmpty())
        return false;

    QString bufferStr = _q_decodeFtpText(buffer).trimmed(); // 使用UTF-8优先、GBK回退的方式解析目录行，避免中文文件名在LIST阶段乱码。

    // Unix style FTP servers
    QRegExp unixPattern(QLatin1String("^([\\-dl])([a-zA-Z\\-]{9,9})\\s+\\d+\\s+(\\S*)\\s+"
                                      "(\\S*)\\s+(\\d+)\\s+(\\S+\\s+\\S+\\s+\\S+)\\s+(\\S.*)"));
    if (unixPattern.indexIn(bufferStr) == 0) {
        _q_parseUnixDir(unixPattern.capturedTexts(), userName, info);
        return true;
    }

    // DOS style FTP servers
    QRegExp dosPattern(QLatin1String("^(\\d\\d-\\d\\d-\\d\\d\\d?\\d?\\ \\ \\d\\d:\\d\\d[AP]M)\\s+"
                                     "(<DIR>|\\d+)\\s+(\\S.*)$"));
    if (dosPattern.indexIn(bufferStr) == 0) {
        _q_parseDosDir(dosPattern.capturedTexts(), userName, info);
        return true;
    }

    // Unsupported
    return false;
}

void QFtpDTP::socketConnected()
{
    if (encryptionEnabled) { // 加密数据连接的 connected 信号只代表 TCP 已连接，还必须确认 TLS 状态。
        QSslSocket *sslSocket = qobject_cast<QSslSocket *>(socket); // 将通用数据 socket 转换为 SSL socket，以读取实际加密状态。
        if (!sslSocket || !sslSocket->isEncrypted()) // TCP 已连接但 TLS 握手尚未完成时不能提前发送 FTP 传输命令。
            return; // 等待 encrypted 信号再次进入该函数，避免服务器在数据通道未就绪时收到 RETR 或 LIST。
    } // 结束加密握手状态检查。
    connectionEstablished = true; // 到达这里表示明文 TCP 或加密 TLS 均已完全就绪，之后关闭可按传输结束处理。
    bytesDone = 0;
    emit activity(); // 数据连接完全建立属于有效活动，刷新操作计时器并允许后续传输继续执行。
#if defined(QFTPDTP_DEBUG)
    qDebug("QFtpDTP::connectState(CsConnected)");
#endif
    emit connectState(QFtpDTP::CsConnected);
}

void QFtpDTP::socketReadyRead()
{
    if (!socket)
        return;

    emit activity(); // 收到数据说明传输仍在推进，刷新无活动计时器，避免大文件下载被固定时长误中断。
    if (pi->currentCommand().isEmpty()) {
        socket->close();
#if defined(QFTPDTP_DEBUG)
        qDebug("QFtpDTP::connectState(CsClosed)");
#endif
        emit connectState(QFtpDTP::CsClosed);
        return;
    }

    if (pi->abortState == QFtpPI::AbortStarted) {
        // discard data
        socket->readAll();
        return;
    }

    if (pi->currentCommand().startsWith(QLatin1String("LIST"))) {
        while (socket->canReadLine()) {
            QUrlInfo i;
            QByteArray line = socket->readLine();
#if defined(QFTPDTP_DEBUG)
            qDebug("QFtpDTP read (list): '%s'", line.constData());
#endif
            if (parseDir(line, QLatin1String(""), &i)) {
                emit listInfo(i);
            } else {
                // some FTP servers don't return a 550 if the file or directory
                // does not exist, but rather write a text to the data socket
                // -- try to catch these cases
                if (line.endsWith("No such file or directory\r\n"))
                    err = _q_decodeFtpText(line); // 与目录名称使用相同解码规则，保证服务器返回的中文错误文本可读。
            }
        }
    } else {
        if (!is_ba && data.dev) {
            do {
                QByteArray ba;
                ba.resize(socket->bytesAvailable());
                qint64 bytesRead = socket->read(ba.data(), ba.size());
                if (bytesRead < 0) {
                    // a read following a readyRead() signal will
                    // never fail.
                    return;
                }
                ba.resize(bytesRead);
                bytesDone += bytesRead;
#if defined(QFTPDTP_DEBUG)
                qDebug("QFtpDTP read: %lli bytes (total %lli bytes)", bytesRead, bytesDone);
#endif
                if (data.dev)       // make sure it wasn't deleted in the slot
                    data.dev->write(ba);
                emit dataTransferProgress(bytesDone, bytesTotal);

                // Need to loop; dataTransferProgress is often connected to
                // slots that update the GUI (e.g., progress bar values), and
                // if events are processed, more data may have arrived.
            } while (socket->bytesAvailable());
        } else {
#if defined(QFTPDTP_DEBUG)
            qDebug("QFtpDTP readyRead: %lli bytes available (total %lli bytes read)",
                   bytesAvailable(), bytesDone);
#endif
            emit dataTransferProgress(bytesDone+socket->bytesAvailable(), bytesTotal);
            emit readyRead();
        }
    }
}

void QFtpDTP::socketError(QAbstractSocket::SocketError e)
{
    // FTP 数据连接通过对端关闭标记传输结束，因此 RemoteHostClosedError 不应被当作下载失败重复上报。
    if (e == QTcpSocket::RemoteHostClosedError || errorReported) // 正常对端关闭交给 disconnected 处理，已上报的错误则直接忽略。
        return; // 阻止正常 EOF 或重复错误破坏现有连接关闭与命令完成流程。

    errorReported = true; // 记录第一次真实错误，后续 disconnected 不再重复发送连接失败状态。
    err = socket ? socket->errorString() : QFtp::tr("Data connection failed"); // 保存具体 socket 错误，供协议层生成明确的下载失败原因。
    if (e == QTcpSocket::HostNotFoundError) {
#if defined(QFTPDTP_DEBUG)
        qDebug("QFtpDTP::connectState(CsHostNotFound)");
#endif
        emit connectState(QFtpDTP::CsHostNotFound);
    } else { // 除主机查找失败外的连接拒绝、TLS 握手失败及其他网络错误都统一作为数据连接失败上报。
        // 原实现只处理两种 socket 错误，其余错误会遗留 PASV 等待标记，导致下载永久无响应。
#if defined(QFTPDTP_DEBUG)
        qDebug("QFtpDTP::connectState(CsConnectionRefused)");
#endif
        emit connectState(QFtpDTP::CsConnectionRefused);
    }
}

void QFtpDTP::socketConnectionClosed()
{
    if (!socket) // 数据 socket 可能已被中止操作释放，此时没有可读数据也没有可上报的连接。
        return; // 空指针情况下直接退出，避免关闭信号晚于对象清理时发生崩溃。

    // 先读取 TLS 解密缓冲区中随 EOF 一起到达的剩余数据，避免文件尾部或目录列表末尾丢失。
    if (socket->bytesAvailable() && !pi->currentCommand().isEmpty()) // 仅在仍有可读数据且当前传输命令有效时调用统一接收逻辑。
        socketReadyRead(); // 复用 readyRead 处理流程，将尾部数据写入目标设备或触发上层读取。
    bytesFromSocket = socket->readAll(); // 保存关闭后仍未被上层取走的数据，保证 get 完成后 readAll 仍能读取完整内容。

    if (!is_ba && data.dev) // 直接写入外部 QIODevice 的下载在连接关闭后不再需要保留设备指针。
        clearData(); // 清除设备关联，防止后续信号继续访问已结束传输的设备。

    emit activity(); // 数据连接关闭会推动 226 响应处理，属于有效协议活动，需要刷新计时器。
    if (!connectionEstablished && !errorReported) { // 如果连接尚未完成 TCP/TLS 建连就关闭，且尚未报告错误，则按建连失败处理。
        errorReported = true; // 标记建连失败已经上报，避免后续错误信号再次结束同一命令。
        err = QFtp::tr("Data connection closed before it was established"); // 给出明确的提前关闭原因，便于定位服务器或 TLS 握手问题。
        emit connectState(QFtpDTP::CsConnectionRefused); // 通知协议状态机退出 PASV/EPSV 等待并向上层报告失败。
        return; // 建连失败已完成通知，不再发送代表正常传输结束的 CsClosed。
    } // 结束数据连接提前关闭处理。
    if (errorReported) // 若错误已经通过 socketError 上报，则关闭信号只负责资源收尾。
        return; // 抑制重复 CsClosed，防止同一失败被再次解释为正常完成。
#if defined(QFTPDTP_DEBUG)
    qDebug("QFtpDTP::connectState(CsClosed)");
#endif
    emit connectState(QFtpDTP::CsClosed);
}

void QFtpDTP::socketBytesWritten(qint64 bytes)
{
    bytesDone += bytes;
    emit activity(); // 上传数据持续写入也说明操作正常推进，刷新无活动计时器以避免误报超时。
#if defined(QFTPDTP_DEBUG)
    qDebug("QFtpDTP::bytesWritten(%lli)", bytesDone);
#endif
    emit dataTransferProgress(bytesDone, bytesTotal);
    if (callWriteData)
        writeData();
}

void QFtpDTP::setupSocket()
{
    socket = listener.nextPendingConnection();
    if (!socket) // 主动模式监听器可能在新连接信号后无法取得有效连接，需要防止空指针访问。
        return; // 没有挂起连接时直接退出，等待后续连接或操作超时处理。
    errorReported = false; // 新接受的主动数据连接重置错误标记，避免沿用上一次连接状态。
    connectionEstablished = true; // nextPendingConnection 返回的 socket 已完成 TCP 建连，其关闭应按传输结束处理。
    encryptionEnabled = false; // 当前实现仅对被动 FTPS 数据连接启用 TLS，主动明文 FTP 不执行 SSL 握手。
    bytesFromSocket.clear(); // 清空旧连接的缓存数据，防止不同文件或目录列表之间混入残留字节。
    socket->setObjectName(QLatin1String("QFtpDTP Active state socket"));
    connect(socket, SIGNAL(connected()), SLOT(socketConnected()));
    connect(socket, SIGNAL(readyRead()), SLOT(socketReadyRead()));
    connect(socket, SIGNAL(error(QAbstractSocket::SocketError)), SLOT(socketError(QAbstractSocket::SocketError)));
    connect(socket, SIGNAL(disconnected()), SLOT(socketConnectionClosed()));
    connect(socket, SIGNAL(bytesWritten(qint64)), SLOT(socketBytesWritten(qint64)));

    listener.close();
}

void QFtpDTP::clearData()
{
    is_ba = false;
    data.dev = 0;
}

/**********************************************************************
 *
 * QFtpPI implemenatation
 *
 *********************************************************************/
QFtpPI::QFtpPI(QObject *parent) :
    QObject(parent),
    rawCommand(false),
    transferConnectionExtended(true),
    dtp(this),
    commandSocket(0),
    ftpConnectionMode(QFtp::PlainText), // 默认使用普通 FTP，只有调用方显式选择 FTPS 模式时才执行 TLS 相关流程。
    socketErrorReported(false), // 初始没有控制 socket 错误，允许连接阶段的第一次异常正常上报。
    state(Begin), abortState(None),
    currentCmd(QString()),
    waitForDtpToConnect(false),
    waitForDtpToClose(false)
{
    commandSocket.setObjectName(QLatin1String("QFtpPI_socket"));
    connect(&commandSocket, SIGNAL(hostFound()),
            SLOT(hostFound()));
    connect(&commandSocket, SIGNAL(connected()),
            SLOT(connected()));
    connect(&commandSocket, SIGNAL(encrypted()), // 监听控制连接 TLS 握手完成事件，不能用 TCP connected 代替加密就绪状态。
            SLOT(encrypted())); // 握手完成后进入统一处理函数，分别衔接显式和隐式 FTPS 的后续协议步骤。
    connect(&commandSocket, SIGNAL(disconnected()),
            SLOT(connectionClosed()));
    connect(&commandSocket, SIGNAL(readyRead()),
            SLOT(readyRead()));
    connect(&commandSocket, SIGNAL(error(QAbstractSocket::SocketError)),
            SLOT(error(QAbstractSocket::SocketError)));

    connect(&dtp, SIGNAL(connectState(int)),
             SLOT(dtpConnectState(int)));
    connect(&dtp, SIGNAL(activity()), // 将数据通道的连接、读写和关闭活动传递给控制协议层。
             SLOT(restartOperationTimer())); // 每次数据活动都刷新计时器，使超时表示真正无响应而不是文件传输总时长。

    operationTimer.setSingleShot(true); // 使用单次计时器，每次有效活动重新启动，超时后只触发一次错误处理。
    connect(&operationTimer, SIGNAL(timeout()), SLOT(operationTimeout())); // 超时后进入统一退出逻辑，中止卡住的操作并通知上层。
} // 结束协议解释器构造及新增 TLS、超时信号连接。

QFtpPI::~QFtpPI() // 在C++按逆序销毁成员之前主动停止全部网络回调，保证协议状态在整个析构过程中有效。
{ // 开始按控制连接、数据连接和定时器的顺序执行安全收尾。
    operationTimer.stop(); // 停止析构期间的操作超时回调，避免对象销毁过程中再次进入错误处理。
    disconnect(&commandSocket, 0, this, 0); // 切断控制socket到协议层的回调，防止abort在成员析构时访问已释放状态。
    disconnect(&dtp, 0, this, 0); // 切断DTP到协议层的连接状态通知，避免析构过程中推进或结束FTP命令。
    dtp.shutdown(); // 在currentCmd等成员销毁前断开并关闭数据socket，消除延迟disconnected导致的悬空访问。
    commandSocket.abort(); // 最后关闭控制连接，此后不会再向当前协议对象发送任何回调。
} // 所有异步回调均已隔离，允许C++继续按成员逆序完成对象销毁。

void QFtpPI::connectToHost(const QString &host, quint16 port, QFtp::ConnectionMode mode) // 按指定安全模式建立控制连接，并重置上次连接遗留的协议状态。
{ // 开始初始化并发起指定模式的控制连接。
    ftpConnectionMode = mode; // 保存本次连接模式，后续欢迎响应和 TLS 握手完成处理均依据该值选择流程。
    socketErrorReported = false; // 清除旧连接的错误上报标记，确保新连接失败时能够正常结束 ConnectToHost 命令。
    state = Begin; // 协议状态回到初始阶段，等待服务器欢迎响应或隐式 TLS 握手结果。
    abortState = None; // 清除旧连接的中止状态，避免历史 ABOR 流程干扰本次登录和下载。
    currentCmd.clear(); // 清空上次正在执行的原始 FTP 命令，防止新连接误沿用旧命令状态。
    pendingCommands.clear(); // 清空协议层未执行命令，避免旧连接的命令被发送到新服务器。
    replyText.clear(); // 清除上次未处理完的服务器响应，防止响应拼接造成解析错误。
    waitForDtpToConnect = false; // 重置被动数据连接等待标记，避免新连接在发送命令前就被旧标记阻塞。
    waitForDtpToClose = false; // 重置数据关闭等待标记，确保新连接能够正常处理控制响应。
    if (ftpConnectionMode != QFtp::PlainText) { // 只有 FTPS 需要保存并复用 TLS 会话，普通 FTP 不修改 SSL 默认配置。
        QSslConfiguration configuration = commandSocket.sslConfiguration(); // 取得调用方已设置的 SSL 配置，在其基础上调整会话选项。
        configuration.setSslOption(QSsl::SslOptionDisableSessionSharing, false); // 启用 TLS 会话共享，使数据连接能够使用控制连接协商出的会话。
        configuration.setSslOption(QSsl::SslOptionDisableSessionPersistence, false); // 启用会话持久化，确保 Qt 保存可传递给被动数据连接的会话票据。
        commandSocket.setSslConfiguration(configuration); // 在握手前写回配置，保证控制连接成功后能够取得有效会话。
    } // 结束 FTPS 会话共享与持久化配置。
    restartOperationTimer(); // 从发起连接开始监控无活动时长，覆盖 DNS、TCP、TLS 及欢迎响应等待阶段。

    emit connectState(QFtp::HostLookup);
#ifndef QT_NO_BEARERMANAGEMENT
    //copy network session down to the socket & DTP
    commandSocket.setProperty("_q_networksession", property("_q_networksession"));
    dtp.setProperty("_q_networksession", property("_q_networksession"));
#endif
    if (ftpConnectionMode == QFtp::ImplicitTls) // 隐式 FTPS 要求在读取任何 FTP 明文响应前先完成 TLS 握手。
        commandSocket.connectToHostEncrypted(host, port); // 建立 TCP 后立即启动 TLS 客户端握手，加密就绪后再处理服务器欢迎响应。
    else // 明文 FTP 和显式 FTPS 都先建立普通 TCP 控制连接。
        commandSocket.connectToHost(host, port); // 显式 FTPS 将在收到 220 欢迎响应后发送 AUTH TLS，普通 FTP 则直接登录。
}

/*
  Sends the sequence of commands \a cmds to the FTP server. When the commands
  are all done the finished() signal is emitted. When an error occurs, the
  error() signal is emitted.

  If there are pending commands in the queue this functions returns false and
  the \a cmds are not added to the queue; otherwise it returns true.
*/
bool QFtpPI::sendCommands(const QStringList &cmds)
{
    if (!pendingCommands.isEmpty())
        return false;

    if (commandSocket.state() != QTcpSocket::ConnectedState || state!=Idle) {
        operationTimer.stop(); // 未连接错误会立即结束当前操作，因此不再保留无活动超时计时。
        emit error(QFtp::NotConnected, QFtp::tr("Not connected"));
        return true; // there are no pending commands
    }

    pendingCommands = cmds;
    startNextCmd();
    return true;
}

void QFtpPI::clearPendingCommands()
{
    operationTimer.stop(); // 清空命令表示当前操作已终止，必须同步停止超时，避免空操作误报。
    pendingCommands.clear();
    dtp.abortConnection();
    currentCmd.clear();
    waitForDtpToConnect = false; // 清除数据建连等待标记，确保错误处理后状态机不再被旧 PASV 状态阻塞。
    waitForDtpToClose = false; // 清除数据关闭等待标记，允许后续错误或新操作正常处理控制响应。
    state = Idle;
}

void QFtpPI::abort()
{
    pendingCommands.clear();

    if (abortState != None)
        // ABOR already sent
        return;

    abortState = AbortStarted;
#if defined(QFTPPI_DEBUG)
    qDebug("QFtpPI send: ABOR");
#endif
    commandSocket.write("ABOR\r\n", 6);
    restartOperationTimer(); // ABOR 发出后开始等待服务器响应，同时刷新计时器防止中止流程永久等待。

    if (currentCmd.startsWith(QLatin1String("STOR ")))
        dtp.abortConnection();
}

void QFtpPI::hostFound()
{
    emit connectState(QFtp::Connecting);
}

void QFtpPI::connected()
{
    state = Begin;
#if defined(QFTPPI_DEBUG)
//    qDebug("QFtpPI state: %d [connected()]", state);
#endif
    // try to improve performance by setting TCP_NODELAY
    commandSocket.setSocketOption(QAbstractSocket::LowDelayOption, 1);
    restartOperationTimer(); // TCP 已建立但 TLS 或欢迎响应仍可能等待，因此刷新并继续监控后续连接活动。

    // connectToHostEncrypted 会先发出 TCP connected，再执行 TLS 握手，因此隐式 FTPS 必须等待 encrypted 才能报告已连接。
    if (ftpConnectionMode != QFtp::ImplicitTls) // 明文 FTP 和显式 FTPS 在 TCP 建连后保持原有的 Connected 状态通知。
        emit connectState(QFtp::Connected); // 通知上层 TCP 控制连接已经建立，显式 FTPS 的 AUTH TLS 将由欢迎响应处理继续触发。
} // 结束 TCP 控制连接建立处理。

void QFtpPI::encrypted() // 控制连接 TLS 握手完成后调用，衔接两种 FTPS 模式各自不同的后续流程。
{ // 开始处理控制通道加密就绪事件。
    restartOperationTimer(); // TLS 握手完成属于有效连接活动，刷新等待欢迎响应或连接完成命令的计时器。
    if (ftpConnectionMode == QFtp::ImplicitTls && state == Begin) { // 隐式 FTPS 在初始阶段完成握手后，才向上层报告控制连接已建立。
        emit connectState(QFtp::Connected); // 发出 Connected 状态，随后继续等待服务器通过加密通道发送 220 欢迎响应。
    } else if (state == Encrypting) { // 显式 FTPS 收到 234 后进入 Encrypting，握手完成即代表 AUTH TLS 升级成功。
        // AUTH TLS 升级完成后服务器不会再次发送 220 欢迎响应，因此这里直接结束 ConnectToHost 命令。
        state = Idle; // 控制协议恢复到空闲状态，允许上层继续发送 USER、PASS 等登录命令。
        currentCmd.clear(); // 清除内部 AUTH TLS 命令，避免它被误认为上层排队的下一条命令。
        operationTimer.stop(); // 连接即将正常完成，先停止计时；若上层立即排队登录命令，会重新启动计时。
        emit finished(QFtp::tr("Connected to host %1").arg(commandSocket.peerName())); // 完成 ConnectToHost 并触发后续登录流程。
    } // 结束显式或隐式 FTPS 握手完成分支。
} // 结束控制连接 TLS 握手完成处理。

void QFtpPI::connectionClosed()
{
    const bool reportError = !socketErrorReported // 只有尚未通过 error 槽上报过错误时，才考虑在 disconnected 中补充失败通知。
            && !currentCmd.startsWith(QLatin1String("QUIT")) // 正常 QUIT 导致的关闭不属于失败，不生成错误完成状态。
            && (state != Idle || !currentCmd.isEmpty() || !pendingCommands.isEmpty()); // 仅在仍有连接流程、执行中命令或待执行命令时报告异常断开。
    socketErrorReported = true; // 记录本次关闭已经处理，防止随后的 socket error 再重复通知上层。
    operationTimer.stop(); // 控制连接已经断开，不再需要通过超时结束当前操作。
    commandSocket.close();
    emit connectState(QFtp::Unconnected);
    if (reportError) // 若关闭发生在有效命令执行期间且不是正常 QUIT，则必须显式结束该命令。
        emit error(QFtp::NotConnected, QFtp::tr("Connection closed by remote host")); // 上报未连接错误，避免命令在 disconnected 后永久处于未完成状态。
}

void QFtpPI::delayedCloseFinished()
{
    emit connectState(QFtp::Unconnected);
}

void QFtpPI::error(QAbstractSocket::SocketError e)
{
    if (socketErrorReported) // disconnected 或其他 socket 事件已经处理过本次错误时不重复执行错误收尾。
        return; // 直接忽略重复错误，避免同一命令收到多次 commandFinished。
    socketErrorReported = true; // 标记当前连接错误已进入处理流程。
    operationTimer.stop(); // socket 已返回明确错误，立即停止无活动计时器。

    if (e == QTcpSocket::RemoteHostClosedError // 服务器关闭控制连接时，需要区分正常退出和传输中的异常断开。
            && currentCmd.startsWith(QLatin1String("QUIT"))) { // 正在执行 QUIT 时，对端关闭属于可接受的正常退出结果。
        state = Idle; // 恢复正常空闲状态，结束协议层退出流程。
        currentCmd.clear(); // 清除 QUIT 命令，防止关闭完成后仍被当作执行中命令。
        pendingCommands.clear(); // 退出后不再执行任何剩余控制命令。
        emit connectState(QFtp::Unconnected);
        emit finished(QFtp::tr("Connection closed")); // 将 QUIT 后的正常断开按成功完成通知上层。
        return; // 正常退出处理完毕，不再进入通用错误映射。
    } // 结束 QUIT 对端正常关闭分支。

    const bool operationInProgress = state != Idle || !currentCmd.isEmpty() // 判断错误发生时是否存在需要显式结束的连接流程或当前命令。
            || !pendingCommands.isEmpty(); // 待执行命令非空同样表示操作未完成，不能只更新连接状态而遗漏错误通知。
    QFtp::Error ftpError = QFtp::UnknownError; // 默认将所有未单独分类的 SSL 和网络错误映射为 UnknownError。
    QString errorText = commandSocket.errorString(); // 保留 Qt 提供的原始错误描述，便于诊断 TLS 握手及系统网络问题。
    if (e == QTcpSocket::HostNotFoundError) { // 单独处理 DNS 或主机解析失败，保持 QFtp 原有错误分类。
        ftpError = QFtp::HostNotFound; // 向上层返回 HostNotFound，而不是笼统的连接失败。
        errorText = QFtp::tr("Host %1 not found").arg(commandSocket.peerName()); // 在错误文本中包含无法解析的目标主机名。
    } else if (e == QTcpSocket::ConnectionRefusedError) {
        ftpError = QFtp::ConnectionRefused; // 将服务器拒绝 TCP 连接映射为 ConnectionRefused。
        errorText = QFtp::tr("Connection refused to host %1").arg(commandSocket.peerName()); // 在错误文本中保留拒绝连接的目标主机。
    } else if (e == QTcpSocket::SocketTimeoutError) {
        ftpError = QFtp::ConnectionRefused; // 保持原有行为，将系统级连接超时归入 ConnectionRefused。
        errorText = QFtp::tr("Connection timed out to host %1").arg(commandSocket.peerName()); // 在错误文本中指出发生连接超时的目标主机。
    } else if (e == QTcpSocket::RemoteHostClosedError) { // 非 QUIT 场景下的对端主动关闭需要映射为未连接错误。
        ftpError = QFtp::NotConnected; // 使用 NotConnected 表示控制通道已经不可用。
    } // 结束 socket 错误类型到 QFtp 错误类型的映射。

    emit connectState(QFtp::Unconnected); // 无论错误类型如何都先通知上层控制连接已经进入未连接状态。
    if (operationInProgress) // 只有存在执行中操作时才发送 error，避免空闲断线触发无命令可完成的警告。
        emit error(ftpError, errorText); // 结束当前命令并返回分类后的错误及详细文本。
} // 结束控制 socket 错误处理。

void QFtpPI::restartOperationTimer() // 在控制响应、数据读写和连接状态推进时调用，实现无活动超时而非总时长限制。
{ // 开始刷新操作计时器。
    if (state != Idle || !currentCmd.isEmpty() || !pendingCommands.isEmpty()) // 只有仍存在连接流程或命令时才计时，空闲连接不触发误报。
        operationTimer.start(30000); // 每次有效活动重新计时 30 秒，大文件只要持续传输就不会被中断。
} // 结束操作计时器刷新。

void QFtpPI::operationTimeout() // 30 秒内没有任何控制或数据活动时执行，主动打破永久等待状态。
{ // 开始处理无活动超时。
    if (state == Idle && currentCmd.isEmpty() && pendingCommands.isEmpty()) // 若超时信号到达时操作已完成，则无需再生成错误。
        return; // 空闲状态下直接忽略迟到的超时事件。

    socketErrorReported = true; // 标记本次连接错误已经处理，防止随后 abort 的断开信号重复上报。
    emit error(QFtp::UnknownError, QFtp::tr("FTP operation timed out")); // 先以明确超时原因结束当前命令，使上层收到 commandFinished(error=true)。
    commandSocket.abort(); // 中止可能已失去响应的控制连接，释放 socket 并触发未连接状态。
    dtp.abortConnection(); // 同时中止数据连接，清理 PASV、TLS 握手或文件传输的等待状态。
}

void QFtpPI::readyRead()
{
    if (waitForDtpToClose)
        return;

    while (commandSocket.canReadLine()) {
        restartOperationTimer(); // 每收到一行有效服务器响应都刷新计时，多行响应和连续命令不会误判为无响应。
        // read line with respect to line continuation
        QString line = _q_decodeFtpText(commandSocket.readLine()); // 按服务器实际编码解析响应行，保留中文响应内容并避免乱码。
        if (replyText.isEmpty()) {
            if (line.length() < 3) {
                // protocol error
                return;
            }
            const int lowerLimit[3] = {1,0,0};
            const int upperLimit[3] = {5,5,9};
            for (int i=0; i<3; i++) {
                replyCode[i] = line[i].digitValue();
                if (replyCode[i]<lowerLimit[i] || replyCode[i]>upperLimit[i]) {
                    // protocol error
                    return;
                }
            }
        }
        QString endOfMultiLine(4, QLatin1Char(' ')); // 预先分配四个字符位置，避免对空QString写入索引0到3时触发QCharRef越界警告。
        endOfMultiLine[0] = '0' + replyCode[0];
        endOfMultiLine[1] = '0' + replyCode[1];
        endOfMultiLine[2] = '0' + replyCode[2];
        endOfMultiLine[3] = QLatin1Char(' ');
        QString lineCont(endOfMultiLine);
        lineCont[3] = QLatin1Char('-');
        QString lineLeft4 = line.left(4);

        while (lineLeft4 != endOfMultiLine) {
            if (lineLeft4 == lineCont)
                replyText += line.mid(4); // strip 'xyz-'
            else
                replyText += line;
            if (!commandSocket.canReadLine())
                return;
            line = _q_decodeFtpText(commandSocket.readLine()); // 多行响应同样使用UTF-8优先、GBK回退的解码规则。
            lineLeft4 = line.left(4);
        }
        replyText += line.mid(4); // strip reply code 'xyz '
        if (replyText.endsWith(QLatin1String("\r\n")))
            replyText.chop(2);

        if (processReply())
            replyText = QLatin1String("");
    }
}

/*
  Process a reply from the FTP server.

  Returns true if the reply was processed or false if the reply has to be
  processed at a later point.
*/
bool QFtpPI::processReply()
{
#if defined(QFTPPI_DEBUG)
//    qDebug("QFtpPI state: %d [processReply() begin]", state);
    if (replyText.length() < 400)
        qDebug("QFtpPI recv: %d %s", 100*replyCode[0]+10*replyCode[1]+replyCode[2], replyText.toLatin1().constData());
    else
        qDebug("QFtpPI recv: %d (text skipped)", 100*replyCode[0]+10*replyCode[1]+replyCode[2]);
#endif

    int replyCodeInt = 100*replyCode[0] + 10*replyCode[1] + replyCode[2];

    // process 226 replies ("Closing Data Connection") only when the data
    // connection is really closed to avoid short reads of the DTP
    if (replyCodeInt == 226 || (replyCodeInt == 250 && currentCmd.startsWith(QLatin1String("RETR")))) {
        if (dtp.state() != QTcpSocket::UnconnectedState) {
            waitForDtpToClose = true;
            return false;
        }
    }

    switch (abortState) {
        case AbortStarted:
            abortState = WaitForAbortToFinish;
            break;
        case WaitForAbortToFinish:
            abortState = None;
            return true;
        default:
            break;
    }

    // get new state
    static const State table[5] = {
        /* 1yz   2yz      3yz   4yz      5yz */
        Waiting, Success, Idle, Failure, Failure
    };
    switch (state) {
        case Begin:
            if (replyCode[0] == 1) {
                return true;
            } else if (replyCode[0] == 2) {
                if (ftpConnectionMode == QFtp::ExplicitTls && !commandSocket.isEncrypted()) { // 显式 FTPS 收到 220 且尚未加密时，先执行 AUTH TLS 而不是直接完成连接。
                    currentCmd = QLatin1String("AUTH TLS\r\n"); // 将内部 AUTH TLS 命令记录为当前命令，便于处理 234 响应及失败原因。
                    state = Waiting; // 切换到等待服务器响应状态，阻止登录命令在控制通道加密前提前发送。
                    commandSocket.write(currentCmd.toUtf8()); // AUTH TLS按ASCII兼容的UTF-8发送，同时统一后续中文命令的编码方式。
                    restartOperationTimer(); // 开始监控 AUTH TLS 响应等待，服务器不答复时会按超时结束连接命令。
                    return true; // 本次 220 已处理完毕，必须等待 234 和 TLS 握手，不能继续原有连接完成流程。
                } // 结束显式 FTPS 的 AUTH TLS 发起分支。
                state = Idle;
                operationTimer.stop(); // 普通 FTP 或隐式 FTPS 已完成欢迎响应处理，停止连接阶段计时。
                emit finished(QFtp::tr("Connected to host %1").arg(commandSocket.peerName()));
                break;
            }
            // reply codes not starting with 1 or 2 are not handled.
            return true;
        case Waiting:
            if (static_cast<signed char>(replyCode[0]) < 0 || replyCode[0] > 5)
                state = Failure;
            else
#if defined(Q_OS_IRIX) && defined(Q_CC_GNU)
            {
                // work around a crash on 64 bit gcc IRIX
                State *t = (State *) table;
                state = t[replyCode[0] - 1];
            }
#else
            if (replyCodeInt == 202)
                state = Failure;
            else
                state = table[replyCode[0] - 1];
#endif
            break;
        default:
            // ignore unrequested message
            return true;
    }
#if defined(QFTPPI_DEBUG)
//    qDebug("QFtpPI state: %d [processReply() intermediate]", state);
#endif

    // special actions on certain replies
    emit rawFtpReply(replyCodeInt, replyText);
    if (replyCodeInt == 234 && currentCmd.startsWith(QLatin1String("AUTH TLS"))) { // 服务器同意 AUTH TLS 后，开始在现有控制 socket 上协商 TLS。
        currentCmd.clear(); // AUTH TLS 的 FTP 命令阶段已结束，后续等待的是加密握手而不是普通响应码。
        state = Encrypting; // 进入专门加密状态，避免在握手完成前启动登录或其他 FTP 命令。
        restartOperationTimer(); // 监控 TLS 握手过程，握手无进展时由超时逻辑退出。
        commandSocket.startClientEncryption(); // 以 TLS 客户端身份升级当前控制连接，并保留服务器地址和 SSL 配置。
        return true; // 234 已处理完成，后续连接完成通知由 encrypted 槽负责。
    } // 结束 AUTH TLS 成功响应处理。
    if (rawCommand) {
        rawCommand = false;
    } else if (replyCodeInt == 227) {
        // 227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)
        // rfc959 does not define this response precisely, and gives
        // both examples where the parenthesis are used, and where
        // they are missing. We need to scan for the address and host
        // info.
        QRegExp addrPortPattern(QLatin1String("(\\d+),(\\d+),(\\d+),(\\d+),(\\d+),(\\d+)"));
        if (addrPortPattern.indexIn(replyText) == -1) {
#if defined(QFTPPI_DEBUG)
            qDebug("QFtp: bad 227 response -- address and port information missing");
#endif
            emit error(QFtp::UnknownError, QFtp::tr("Invalid passive mode response")); // PASV 响应缺少地址和端口时立即报错，不再继续发送没有数据通道的传输命令。
            return true; // 无效响应已终结当前操作，停止后续 PASV 状态处理。
        } else {
            QStringList lst = addrPortPattern.capturedTexts();
            const uint port = (lst[5].toUInt() << 8) + lst[6].toUInt(); // 按 FTP 协议将 PASV 响应的两个端口字节组合为实际 TCP 端口。
            if (port == 0 || port > 65535) { // 拒绝零端口和超出 TCP 端口范围的无效响应。
                emit error(QFtp::UnknownError, QFtp::tr("Invalid passive mode port")); // 明确报告被动端口错误，避免连接进入不可退出的等待状态。
                return true; // 当前传输已失败，不再创建数据 socket。
            } // 结束 PASV 端口合法性检查。
            // 数据连接统一使用控制连接的对端地址，规避 PASV 返回 NAT 私网地址或与实际服务器不符地址导致的连接失败。
            const QString host = commandSocket.peerAddress().toString(); // 获取实际建立控制连接的服务器 IP，作为被动数据连接目标地址。
            waitForDtpToConnect = true;
            restartOperationTimer(); // 开始监控被动数据连接的 TCP/TLS 建连过程，防止连接无进展时永久等待。
            dtp.connectToHost(host, quint16(port), commandSocket.isEncrypted(), // 连接 PASV 数据端口，并继承控制连接当前是否加密的实际状态。
                              commandSocket.sslConfiguration(), commandSocket.peerName()); // 同时传递控制会话和原始主机名，实现 TLS 复用及正确证书校验。
        }
    } else if (replyCodeInt == 229) {
        // 229 Extended Passive mode OK (|||10982|)
        int portPos = replyText.indexOf(QLatin1Char('('));
        if (portPos == -1 || portPos + 1 >= replyText.length()) { // EPSV 响应必须包含左括号及其后的分隔符，否则按无效响应处理。
#if defined(QFTPPI_DEBUG)
            qDebug("QFtp: bad 229 response -- port information missing");
#endif
            emit error(QFtp::UnknownError, QFtp::tr("Invalid extended passive mode response")); // EPSV 响应结构不完整时立即终止命令，避免访问不存在的参数字段。
            return true; // 无效 EPSV 响应已处理，不再尝试建立数据连接。
        } else {
            ++portPos;
            QChar delimiter = replyText.at(portPos);
            QStringList epsvParameters = replyText.mid(portPos).split(delimiter);
            bool portOk = false; // 使用显式转换结果标记，区分端口为零和响应字段不是数字两种情况。
            const uint port = epsvParameters.size() > 3 // EPSV 按分隔符拆分后，第四个字段才是服务器数据端口。
                    ? epsvParameters.at(3).toUInt(&portOk) : 0; // 字段存在时转换为无符号整数，字段不足则保留零以触发错误。
            if (!portOk || port == 0 || port > 65535) { // 同时校验数字格式和 TCP 端口合法范围。
                emit error(QFtp::UnknownError, QFtp::tr("Invalid extended passive mode port")); // 返回明确的 EPSV 端口错误并结束当前传输。
                return true; // 不再使用无效端口创建数据连接。
            } // 结束 EPSV 端口解析与合法性检查。

            waitForDtpToConnect = true;
            restartOperationTimer(); // 启动 EPSV 数据建连阶段的无活动监控，覆盖 TCP 和 TLS 握手。
            dtp.connectToHost(commandSocket.peerAddress().toString(), quint16(port), // 使用控制连接的实际服务器地址和 EPSV 返回端口建立数据连接。
                              commandSocket.isEncrypted(), commandSocket.sslConfiguration(), // 继承控制连接的加密状态及 TLS 会话配置。
                              commandSocket.peerName()); // 保留原始服务器名称用于证书主机名校验。
        }

    } else if (replyCodeInt == 230) {
        if (currentCmd.startsWith(QLatin1String("USER ")) && pendingCommands.count()>0 &&
            pendingCommands.first().startsWith(QLatin1String("PASS "))) {
            // no need to send the PASS -- we are already logged in
            pendingCommands.pop_front();
        }
        // 230 User logged in, proceed.
        emit connectState(QFtp::LoggedIn);
    } else if (replyCodeInt == 213) {
        // 213 File status.
        if (currentCmd.startsWith(QLatin1String("SIZE ")))
            dtp.setBytesTotal(replyText.simplified().toLongLong());
    } else if (replyCode[0]==1 && currentCmd.startsWith(QLatin1String("STOR "))) {
        dtp.waitForConnection();
        dtp.writeData();
    }

    // react on new state
    switch (state) {
        case Begin:
            // should never happen
            break;
        case Success:
            // success handling
            state = Idle;
            // no break!
        case Idle:
            if (dtp.hasError()) {
                emit error(QFtp::UnknownError, dtp.errorMessage());
                dtp.clearError();
            }
            startNextCmd();
            break;
        case Waiting:
            // do nothing
            break;
        case Failure:
            // If the EPSV or EPRT commands fail, replace them with
            // the old PASV and PORT instead and try again.
            if (currentCmd.startsWith(QLatin1String("EPSV"))) {
                transferConnectionExtended = false;
                pendingCommands.prepend(QLatin1String("PASV\r\n"));
            } else if (currentCmd.startsWith(QLatin1String("EPRT"))) {
                transferConnectionExtended = false;
                pendingCommands.prepend(QLatin1String("PORT\r\n"));
            } else {
                emit error(QFtp::UnknownError, replyText);
            }
            if (state != Waiting) {
                state = Idle;
                startNextCmd();
            }
            break;
    }
#if defined(QFTPPI_DEBUG)
//    qDebug("QFtpPI state: %d [processReply() end]", state);
#endif
    return true;
}

/*
  Starts next pending command. Returns false if there are no pending commands,
  otherwise it returns true.
*/
bool QFtpPI::startNextCmd()
{
    if (waitForDtpToConnect)
        // don't process any new commands until we are connected
        return true;

#if defined(QFTPPI_DEBUG)
    if (state != Idle)
        qDebug("QFtpPI startNextCmd: Internal error! QFtpPI called in non-Idle state %d", state);
#endif
    if (pendingCommands.isEmpty()) {
        currentCmd.clear();
        operationTimer.stop(); // 所有原始命令均已完成，停止计时，防止空闲控制连接触发无操作超时。
        emit finished(replyText);
        return false;
    }
    currentCmd = pendingCommands.first();

    // PORT and PASV are edited in-place, depending on whether we
    // should try the extended transfer connection commands EPRT and
    // EPSV. The PORT command also triggers setting up a listener, and
    // the address/port arguments are edited in.
    QHostAddress address = commandSocket.localAddress();
    if (currentCmd.startsWith(QLatin1String("PORT"))) {
        if (commandSocket.isEncrypted()) { // 已加密的控制连接若请求 PORT/EPRT，说明调用方尝试使用尚未支持的主动 FTPS。
            // 当前实现仅支持带 TLS 会话复用的被动 FTPS，主动 FTPS 必须立即返回错误，不能进入无法完成的监听流程。
            emit error(QFtp::UnknownError, // 将不支持的主动 FTPS 作为当前命令错误上报，而不是永久等待服务器连接。
                       QFtp::tr("FTPS data connections require passive transfer mode")); // 提示调用方改用 Passive 模式完成加密数据传输。
            return false; // 不再发送 PORT/EPRT 命令，也不再创建主动模式监听器。
        } // 结束主动 FTPS 拒绝分支。
        if ((address.protocol() == QTcpSocket::IPv6Protocol) && transferConnectionExtended) {
            int port = dtp.setupListener(address);
            currentCmd = QLatin1String("EPRT |");
            currentCmd += (address.protocol() == QTcpSocket::IPv4Protocol) ? QLatin1Char('1') : QLatin1Char('2');
            currentCmd += QLatin1Char('|') + address.toString() + QLatin1Char('|') + QString::number(port);
            currentCmd += QLatin1Char('|');
        } else if (address.protocol() == QTcpSocket::IPv4Protocol) {
            int port = dtp.setupListener(address);
            QString portArg;
            quint32 ip = address.toIPv4Address();
            portArg += QString::number((ip & 0xff000000) >> 24);
            portArg += QLatin1Char(',') + QString::number((ip & 0xff0000) >> 16);
            portArg += QLatin1Char(',') + QString::number((ip & 0xff00) >> 8);
            portArg += QLatin1Char(',') + QString::number(ip & 0xff);
            portArg += QLatin1Char(',') + QString::number((port & 0xff00) >> 8);
            portArg += QLatin1Char(',') + QString::number(port & 0xff);

            currentCmd = QLatin1String("PORT ");
            currentCmd += portArg;
        } else {
            // No IPv6 connection can be set up with the PORT
            // command.
            return false;
        }

        currentCmd += QLatin1String("\r\n");
    } else if (currentCmd.startsWith(QLatin1String("PASV"))) {
        if ((address.protocol() == QTcpSocket::IPv6Protocol) && transferConnectionExtended)
            currentCmd = QLatin1String("EPSV\r\n");
    }

    pendingCommands.pop_front();
#if defined(QFTPPI_DEBUG)
    qDebug("QFtpPI send: %s", currentCmd.left(currentCmd.length()-2).toLatin1().constData());
#endif
    state = Waiting;
    commandSocket.write(currentCmd.toUtf8()); // 统一使用UTF-8发送CWD、RETR等命令，确保中文目录和文件名不会在Latin1转换中丢失。
    restartOperationTimer(); // 每发送一条新 FTP 命令都重新开始无活动计时，确保服务器不响应时能够退出。
    return true;
}

void QFtpPI::dtpConnectState(int s)
{
    switch (s) {
        case QFtpDTP::CsClosed:
            if (waitForDtpToClose) {
                // there is an unprocessed reply
                if (processReply())
                    replyText = QLatin1String("");
                else
                    return;
            }
            waitForDtpToClose = false;
            readyRead();
            return;
        case QFtpDTP::CsConnected:
            waitForDtpToConnect = false;
            startNextCmd();
            return;
        case QFtpDTP::CsHostNotFound:
        case QFtpDTP::CsConnectionRefused:
            waitForDtpToConnect = false; // 数据连接失败后清除建连等待标记，防止状态机继续阻止错误收尾。
            waitForDtpToClose = false; // 同时清除关闭等待标记，确保当前错误可以立即完成而无需等待 disconnected。
            { // 使用独立作用域保存并清理本次数据连接错误，避免影响后续重试。
                const QString errorText = dtp.errorMessage().isEmpty() // 优先使用数据 socket 提供的具体错误，缺少描述时使用通用连接拒绝文本。
                        ? QFtp::tr("Connection refused for data connection") // 没有详细错误时返回默认的数据连接失败原因。
                        : dtp.errorMessage(); // 保留 TLS 握手、提前关闭或其他网络错误的详细描述。
                dtp.clearError(); // 上报前清除旧错误，避免下一次数据传输误报上一次失败。
                emit error(QFtp::ConnectionRefused, errorText); // 立即结束当前命令，不再调用 startNextCmd 造成重复完成或继续传输。
            } // 结束数据连接错误保存、清理与上报。
            return;
        default:
            return;
    }
}

/**********************************************************************
 *
 * QFtpPrivate
 *
 *********************************************************************/

class QFtpPrivate
{
    Q_DECLARE_PUBLIC(QFtp)
public:

    inline QFtpPrivate(QFtp *owner) : close_waitForStateChange(false), state(QFtp::Unconnected),
        transferMode(QFtp::Passive), connectionMode(QFtp::PlainText), error(QFtp::NoError), q_ptr(owner) // 默认保持被动明文 FTP，新增连接模式字段不会影响原有初始化行为。
    { }

    ~QFtpPrivate() { while (!pending.isEmpty()) delete pending.takeFirst(); }

    // private slots
    void _q_startNextCommand();
    void _q_piFinished(const QString&);
    void _q_piError(int, const QString&);
    void _q_piConnectState(int);
    void _q_piFtpReply(int, const QString&);

    int addCommand(QFtpCommand *cmd);

    QFtpPI pi;
    QList<QFtpCommand *> pending;
    bool close_waitForStateChange;
    QFtp::State state;
    QFtp::TransferMode transferMode;
    QFtp::ConnectionMode connectionMode; // 保存调用方请求的连接安全模式，供 ConnectToHost 和 Login 排队命令共同使用。
    QFtp::Error error;
    QString errorString;

    QString host;
    quint16 port;
    QString proxyHost;
    quint16 proxyPort;
    QFtp *q_ptr;
};

int QFtpPrivate::addCommand(QFtpCommand *cmd)
{
    pending.append(cmd);

    if (pending.count() == 1) {
        // don't emit the commandStarted() signal before the ID is returned
        QTimer::singleShot(0, q_func(), SLOT(_q_startNextCommand()));
    }
    return cmd->id;
}

/**********************************************************************
 *
 * QFtp implementation
 *
 *********************************************************************/
/*!
    \class QFtp
    \brief The QFtp class provides an implementation of the client side of FTP protocol.

    \ingroup network
    \inmodule QtNetwork


    This class provides a direct interface to FTP that allows you to
    have more control over the requests. However, for new
    applications, it is recommended to use QNetworkAccessManager and
    QNetworkReply, as those classes possess a simpler, yet more
    powerful API.

    The class works asynchronously, so there are no blocking
    functions. If an operation cannot be executed immediately, the
    function will still return straight away and the operation will be
    scheduled for later execution. The results of scheduled operations
    are reported via signals. This approach depends on the event loop
    being in operation.

    The operations that can be scheduled (they are called "commands"
    in the rest of the documentation) are the following:
    connectToHost(), login(), close(), list(), cd(), get(), put(),
    remove(), mkdir(), rmdir(), rename() and rawCommand().

    All of these commands return a unique identifier that allows you
    to keep track of the command that is currently being executed.
    When the execution of a command starts, the commandStarted()
    signal with the command's identifier is emitted. When the command
    is finished, the commandFinished() signal is emitted with the
    command's identifier and a bool that indicates whether the command
    finished with an error.

    In some cases, you might want to execute a sequence of commands,
    e.g. if you want to connect and login to a FTP server. This is
    simply achieved:

    \snippet doc/src/snippets/code/src_network_access_qftp.cpp 0

    In this case two FTP commands have been scheduled. When the last
    scheduled command has finished, a done() signal is emitted with
    a bool argument that tells you whether the sequence finished with
    an error.

    If an error occurs during the execution of one of the commands in
    a sequence of commands, all the pending commands (i.e. scheduled,
    but not yet executed commands) are cleared and no signals are
    emitted for them.

    Some commands, e.g. list(), emit additional signals to report
    their results.

    Example: If you want to download the INSTALL file from the Qt
    FTP server, you would write this:

    \snippet doc/src/snippets/code/src_network_access_qftp.cpp 1

    For this example the following sequence of signals is emitted
    (with small variations, depending on network traffic, etc.):

    \snippet doc/src/snippets/code/src_network_access_qftp.cpp 2

    The dataTransferProgress() signal in the above example is useful
    if you want to show a \link QProgressBar progress bar \endlink to
    inform the user about the progress of the download. The
    readyRead() signal tells you that there is data ready to be read.
    The amount of data can be queried then with the bytesAvailable()
    function and it can be read with the read() or readAll()
    function.

    If the login fails for the above example, the signals would look
    like this:

    \snippet doc/src/snippets/code/src_network_access_qftp.cpp 3

    You can then get details about the error with the error() and
    errorString() functions.

    For file transfer, QFtp can use both active or passive mode, and
    it uses passive file transfer mode by default; see the
    documentation for setTransferMode() for more details about this.

    Call setProxy() to make QFtp connect via an FTP proxy server.

    The functions currentId() and currentCommand() provide more
    information about the currently executing command.

    The functions hasPendingCommands() and clearPendingCommands()
    allow you to query and clear the list of pending commands.

    If you are an experienced network programmer and want to have
    complete control you can use rawCommand() to execute arbitrary FTP
    commands.

    \warning The current version of QFtp doesn't fully support
    non-Unix FTP servers.

    \sa QNetworkAccessManager, QNetworkRequest, QNetworkReply,
        {FTP Example}
*/


/*!
    Constructs a QFtp object with the given \a parent.
*/
QFtp::QFtp(QObject *parent)
    : QObject(parent), d(new QFtpPrivate(this))
{
    d->errorString = tr("Unknown error");

    connect(&d->pi, SIGNAL(connectState(int)),
            SLOT(_q_piConnectState(int)));
    connect(&d->pi, SIGNAL(finished(QString)),
            SLOT(_q_piFinished(QString)));
    connect(&d->pi, SIGNAL(error(int,QString)),
            SLOT(_q_piError(int,QString)));
    connect(&d->pi, SIGNAL(rawFtpReply(int,QString)),
            SLOT(_q_piFtpReply(int,QString)));

    connect(&d->pi.dtp, SIGNAL(readyRead()),
            SIGNAL(readyRead()));
    connect(&d->pi.dtp, SIGNAL(dataTransferProgress(qint64,qint64)),
            SIGNAL(dataTransferProgress(qint64,qint64)));
    connect(&d->pi.dtp, SIGNAL(listInfo(QUrlInfo)),
            SIGNAL(listInfo(QUrlInfo)));
}

/*!
    \enum QFtp::State

    This enum defines the connection state:

    \value Unconnected There is no connection to the host.
    \value HostLookup A host name lookup is in progress.
    \value Connecting An attempt to connect to the host is in progress.
    \value Connected Connection to the host has been achieved.
    \value LoggedIn Connection and user login have been achieved.
    \value Closing The connection is closing down, but it is not yet
    closed. (The state will be \c Unconnected when the connection is
    closed.)

    \sa stateChanged() state()
*/
/*!
    \enum QFtp::TransferMode

    FTP works with two socket connections; one for commands and
    another for transmitting data. While the command connection is
    always initiated by the client, the second connection can be
    initiated by either the client or the server.

    This enum defines whether the client (Passive mode) or the server
    (Active mode) should set up the data connection.

    \value Passive The client connects to the server to transmit its
    data.

    \value Active The server connects to the client to transmit its
    data.
*/
/*!
    \enum QFtp::TransferType

    This enum identifies the data transfer type used with get and
    put commands.

    \value Binary The data will be transferred in Binary mode.

    \value Ascii The data will be transferred in Ascii mode and new line
    characters will be converted to the local format.
*/
/*!
    \enum QFtp::Error

    This enum identifies the error that occurred.

    \value NoError No error occurred.
    \value HostNotFound The host name lookup failed.
    \value ConnectionRefused The server refused the connection.
    \value NotConnected Tried to send a command, but there is no connection to
    a server.
    \value UnknownError An error other than those specified above
    occurred.

    \sa error()
*/

/*!
    \enum QFtp::Command

    This enum is used as the return value for the currentCommand() function.
    This allows you to perform specific actions for particular
    commands, e.g. in a FTP client, you might want to clear the
    directory view when a list() command is started; in this case you
    can simply check in the slot connected to the start() signal if
    the currentCommand() is \c List.

    \value None No command is being executed.
    \value SetTransferMode set the \link TransferMode transfer\endlink mode.
    \value SetProxy switch proxying on or off.
    \value ConnectToHost connectToHost() is being executed.
    \value Login login() is being executed.
    \value Close close() is being executed.
    \value List list() is being executed.
    \value Cd cd() is being executed.
    \value Get get() is being executed.
    \value Put put() is being executed.
    \value Remove remove() is being executed.
    \value Mkdir mkdir() is being executed.
    \value Rmdir rmdir() is being executed.
    \value Rename rename() is being executed.
    \value RawCommand rawCommand() is being executed.

    \sa currentCommand()
*/

/*!
    \fn void QFtp::stateChanged(int state)

    This signal is emitted when the state of the connection changes.
    The argument \a state is the new state of the connection; it is
    one of the \l State values.

    It is usually emitted in response to a connectToHost() or close()
    command, but it can also be emitted "spontaneously", e.g. when the
    server closes the connection unexpectedly.

    \sa connectToHost() close() state() State
*/

/*!
    \fn void QFtp::listInfo(const QUrlInfo &i);

    This signal is emitted for each directory entry the list() command
    finds. The details of the entry are stored in \a i.

    \sa list()
*/

/*!
    \fn void QFtp::commandStarted(int id)

    This signal is emitted when processing the command identified by
    \a id starts.

    \sa commandFinished() done()
*/

/*!
    \fn void QFtp::commandFinished(int id, bool error)

    This signal is emitted when processing the command identified by
    \a id has finished. \a error is true if an error occurred during
    the processing; otherwise \a error is false.

    \sa commandStarted() done() error() errorString()
*/

/*!
    \fn void QFtp::done(bool error)

    This signal is emitted when the last pending command has finished;
    (it is emitted after the last command's commandFinished() signal).
    \a error is true if an error occurred during the processing;
    otherwise \a error is false.

    \sa commandFinished() error() errorString()
*/

/*!
    \fn void QFtp::readyRead()

    This signal is emitted in response to a get() command when there
    is new data to read.

    If you specify a device as the second argument in the get()
    command, this signal is \e not emitted; instead the data is
    written directly to the device.

    You can read the data with the readAll() or read() functions.

    This signal is useful if you want to process the data in chunks as
    soon as it becomes available. If you are only interested in the
    complete data, just connect to the commandFinished() signal and
    read the data then instead.

    \sa get() read() readAll() bytesAvailable()
*/

/*!
    \fn void QFtp::dataTransferProgress(qint64 done, qint64 total)

    This signal is emitted in response to a get() or put() request to
    indicate the current progress of the download or upload.

    \a done is the amount of data that has already been transferred
    and \a total is the total amount of data to be read or written. It
    is possible that the QFtp class is not able to determine the total
    amount of data that should be transferred, in which case \a total
    is 0. (If you connect this signal to a QProgressBar, the progress
    bar shows a busy indicator if the total is 0).

    \warning \a done and \a total are not necessarily the size in
    bytes, since for large files these values might need to be
    "scaled" to avoid overflow.

    \sa get(), put(), QProgressBar
*/

/*!
    \fn void QFtp::rawCommandReply(int replyCode, const QString &detail);

    This signal is emitted in response to the rawCommand() function.
    \a replyCode is the 3 digit reply code and \a detail is the text
    that follows the reply code.

    \sa rawCommand()
*/

/*!
    Connects to the FTP server \a host using port \a port.

    The stateChanged() signal is emitted when the state of the
    connecting process changes, e.g. to \c HostLookup, then \c
    Connecting, then \c Connected.

    The function does not block and returns immediately. The command
    is scheduled, and its execution is performed asynchronously. The
    function returns a unique identifier which is passed by
    commandStarted() and commandFinished().

    When the command is started the commandStarted() signal is
    emitted. When it is finished the commandFinished() signal is
    emitted.

    \sa stateChanged() commandStarted() commandFinished()
*/
int QFtp::connectToHost(const QString &host, quint16 port, ConnectionMode mode) // 创建连接命令并记录安全模式，第三个参数默认值保证旧代码无需修改。
{
    QStringList cmds;
    cmds << host;
    cmds << QString::number((uint)port);
    d->connectionMode = mode; // 在连接命令执行前保存模式，使紧随其后排队的 login 能自动附加 PBSZ 和 PROT 命令。
    int id = d->addCommand(new QFtpCommand(ConnectToHost, cmds));
    d->pi.transferConnectionExtended = true;
    return id;
}

/*!
    Logs in to the FTP server with the username \a user and the
    password \a password.

    The stateChanged() signal is emitted when the state of the
    connecting process changes, e.g. to \c LoggedIn.

    The function does not block and returns immediately. The command
    is scheduled, and its execution is performed asynchronously. The
    function returns a unique identifier which is passed by
    commandStarted() and commandFinished().

    When the command is started the commandStarted() signal is
    emitted. When it is finished the commandFinished() signal is
    emitted.

    \sa commandStarted() commandFinished()
*/
int QFtp::login(const QString &user, const QString &password)
{
    QStringList cmds;
    cmds << (QLatin1String("USER ") + (user.isNull() ? QLatin1String("anonymous") : user) + QLatin1String("\r\n"));
    cmds << (QLatin1String("PASS ") + (password.isNull() ? QLatin1String("anonymous@") : password) + QLatin1String("\r\n"));
    if (d->connectionMode != PlainText) { // 仅 FTPS 登录需要协商数据通道保护，普通 FTP 不增加额外协议命令。
        // 按 RFC 4217 在用户认证完成后设置 TLS 缓冲区并启用私有数据通道，确保后续 LIST、RETR、STOR 均加密。
        cmds << QLatin1String("PBSZ 0\r\n"); // TLS 模式下 PBSZ 必须为零，该命令是服务器接受 PROT 的前置条件。
        cmds << QLatin1String("PROT P\r\n"); // 请求 Private 保护级别，要求被动数据连接使用 TLS 加密而不是明文传输。
    } // 结束 FTPS 数据通道保护命令队列。
    return d->addCommand(new QFtpCommand(Login, cmds));
}

/*!
    Closes the connection to the FTP server.

    The stateChanged() signal is emitted when the state of the
    connecting process changes, e.g. to \c Closing, then \c
    Unconnected.

    The function does not block and returns immediately. The command
    is scheduled, and its execution is performed asynchronously. The
    function returns a unique identifier which is passed by
    commandStarted() and commandFinished().

    When the command is started the commandStarted() signal is
    emitted. When it is finished the commandFinished() signal is
    emitted.

    \sa stateChanged() commandStarted() commandFinished()
*/
int QFtp::close()
{
    return d->addCommand(new QFtpCommand(Close, QStringList(QLatin1String("QUIT\r\n"))));
}

/*!
    Sets the current FTP transfer mode to \a mode. The default is QFtp::Passive.

    \sa QFtp::TransferMode
*/
int QFtp::setTransferMode(TransferMode mode)
{
    int id = d->addCommand(new QFtpCommand(SetTransferMode, QStringList()));
    d->pi.transferConnectionExtended = true;
    d->transferMode = mode;
    return id;
}

/*!
    Enables use of the FTP proxy on host \a host and port \a
    port. Calling this function with \a host empty disables proxying.

    QFtp does not support FTP-over-HTTP proxy servers. Use
    QNetworkAccessManager for this.
*/
int QFtp::setProxy(const QString &host, quint16 port)
{
    QStringList args;
    args << host << QString::number(port);
    return d->addCommand(new QFtpCommand(SetProxy, args));
}

void QFtp::setSslConfiguration(const QSslConfiguration &configuration) // 允许调用方在连接前配置 CA、证书链及对端校验策略。
{ // 开始设置 QFtp 使用的 SSL 配置。
    d->pi.setSslConfiguration(configuration); // 将配置交给协议解释器的控制 socket，被动数据连接建立时会自动复制。
} // 结束 SSL 配置设置。

/*!
    Lists the contents of directory \a dir on the FTP server. If \a
    dir is empty, it lists the contents of the current directory.

    The listInfo() signal is emitted for each directory entry found.

    The function does not block and returns immediately. The command
    is scheduled, and its execution is performed asynchronously. The
    function returns a unique identifier which is passed by
    commandStarted() and commandFinished().

    When the command is started the commandStarted() signal is
    emitted. When it is finished the commandFinished() signal is
    emitted.

    \sa listInfo() commandStarted() commandFinished()
*/
int QFtp::list(const QString &dir)
{
    QStringList cmds;
    cmds << QLatin1String("TYPE A\r\n");
    cmds << QLatin1String(d->transferMode == Passive ? "PASV\r\n" : "PORT\r\n");
    if (dir.isEmpty())
        cmds << QLatin1String("LIST\r\n");
    else
        cmds << (QLatin1String("LIST ") + dir + QLatin1String("\r\n"));
    return d->addCommand(new QFtpCommand(List, cmds));
}

/*!
    Changes the working directory of the server to \a dir.

    The function does not block and returns immediately. The command
    is scheduled, and its execution is performed asynchronously. The
    function returns a unique identifier which is passed by
    commandStarted() and commandFinished().

    When the command is started the commandStarted() signal is
    emitted. When it is finished the commandFinished() signal is
    emitted.

    \sa commandStarted() commandFinished()
*/
int QFtp::cd(const QString &dir)
{
    return d->addCommand(new QFtpCommand(Cd, QStringList(QLatin1String("CWD ") + dir + QLatin1String("\r\n"))));
}

/*!
    Downloads the file \a file from the server.

    If \a dev is 0, then the readyRead() signal is emitted when there
    is data available to read. You can then read the data with the
    read() or readAll() functions.

    If \a dev is not 0, the data is written directly to the device \a
    dev. Make sure that the \a dev pointer is valid for the duration
    of the operation (it is safe to delete it when the
    commandFinished() signal is emitted). In this case the readyRead()
    signal is \e not emitted and you cannot read data with the
    read() or readAll() functions.

    If you don't read the data immediately it becomes available, i.e.
    when the readyRead() signal is emitted, it is still available
    until the next command is started.

    For example, if you want to present the data to the user as soon
    as there is something available, connect to the readyRead() signal
    and read the data immediately. On the other hand, if you only want
    to work with the complete data, you can connect to the
    commandFinished() signal and read the data when the get() command
    is finished.

    The data is transferred as Binary or Ascii depending on the value
    of \a type.

    The function does not block and returns immediately. The command
    is scheduled, and its execution is performed asynchronously. The
    function returns a unique identifier which is passed by
    commandStarted() and commandFinished().

    When the command is started the commandStarted() signal is
    emitted. When it is finished the commandFinished() signal is
    emitted.

    \sa readyRead() dataTransferProgress() commandStarted()
    commandFinished()
*/
int QFtp::get(const QString &file, QIODevice *dev, TransferType type)
{
    QStringList cmds;
    if (type == Binary)
        cmds << QLatin1String("TYPE I\r\n");
    else
        cmds << QLatin1String("TYPE A\r\n");
    cmds << QLatin1String("SIZE ") + file + QLatin1String("\r\n");
    cmds << QLatin1String(d->transferMode == Passive ? "PASV\r\n" : "PORT\r\n");
    cmds << QLatin1String("RETR ") + file + QLatin1String("\r\n");
    return d->addCommand(new QFtpCommand(Get, cmds, dev));
}

/*!
    \overload

    Writes a copy of the given \a data to the file called \a file on
    the server. The progress of the upload is reported by the
    dataTransferProgress() signal.

    The data is transferred as Binary or Ascii depending on the value
    of \a type.

    The function does not block and returns immediately. The command
    is scheduled, and its execution is performed asynchronously. The
    function returns a unique identifier which is passed by
    commandStarted() and commandFinished().

    When the command is started the commandStarted() signal is
    emitted. When it is finished the commandFinished() signal is
    emitted.

    Since this function takes a copy of the \a data, you can discard
    your own copy when this function returns.

    \sa dataTransferProgress() commandStarted() commandFinished()
*/
int QFtp::put(const QByteArray &data, const QString &file, TransferType type)
{
    QStringList cmds;
    if (type == Binary)
        cmds << QLatin1String("TYPE I\r\n");
    else
        cmds << QLatin1String("TYPE A\r\n");
    cmds << QLatin1String(d->transferMode == Passive ? "PASV\r\n" : "PORT\r\n");
    cmds << QLatin1String("ALLO ") + QString::number(data.size()) + QLatin1String("\r\n");
    cmds << QLatin1String("STOR ") + file + QLatin1String("\r\n");
    return d->addCommand(new QFtpCommand(Put, cmds, data));
}

/*!
    Reads the data from the IO device \a dev, and writes it to the
    file called \a file on the server. The data is read in chunks from
    the IO device, so this overload allows you to transmit large
    amounts of data without the need to read all the data into memory
    at once.

    The data is transferred as Binary or Ascii depending on the value
    of \a type.

    Make sure that the \a dev pointer is valid for the duration of the
    operation (it is safe to delete it when the commandFinished() is
    emitted).
*/
int QFtp::put(QIODevice *dev, const QString &file, TransferType type)
{
    QStringList cmds;
    if (type == Binary)
        cmds << QLatin1String("TYPE I\r\n");
    else
        cmds << QLatin1String("TYPE A\r\n");
    cmds << QLatin1String(d->transferMode == Passive ? "PASV\r\n" : "PORT\r\n");
    if (!dev->isSequential())
        cmds << QLatin1String("ALLO ") + QString::number(dev->size()) + QLatin1String("\r\n");
    cmds << QLatin1String("STOR ") + file + QLatin1String("\r\n");
    return d->addCommand(new QFtpCommand(Put, cmds, dev));
}

/*!
    Deletes the file called \a file from the server.

    The function does not block and returns immediately. The command
    is scheduled, and its execution is performed asynchronously. The
    function returns a unique identifier which is passed by
    commandStarted() and commandFinished().

    When the command is started the commandStarted() signal is
    emitted. When it is finished the commandFinished() signal is
    emitted.

    \sa commandStarted() commandFinished()
*/
int QFtp::remove(const QString &file)
{
    return d->addCommand(new QFtpCommand(Remove, QStringList(QLatin1String("DELE ") + file + QLatin1String("\r\n"))));
}

/*!
    Creates a directory called \a dir on the server.

    The function does not block and returns immediately. The command
    is scheduled, and its execution is performed asynchronously. The
    function returns a unique identifier which is passed by
    commandStarted() and commandFinished().

    When the command is started the commandStarted() signal is
    emitted. When it is finished the commandFinished() signal is
    emitted.

    \sa commandStarted() commandFinished()
*/
int QFtp::mkdir(const QString &dir)
{
    return d->addCommand(new QFtpCommand(Mkdir, QStringList(QLatin1String("MKD ") + dir + QLatin1String("\r\n"))));
}

/*!
    Removes the directory called \a dir from the server.

    The function does not block and returns immediately. The command
    is scheduled, and its execution is performed asynchronously. The
    function returns a unique identifier which is passed by
    commandStarted() and commandFinished().

    When the command is started the commandStarted() signal is
    emitted. When it is finished the commandFinished() signal is
    emitted.

    \sa commandStarted() commandFinished()
*/
int QFtp::rmdir(const QString &dir)
{
    return d->addCommand(new QFtpCommand(Rmdir, QStringList(QLatin1String("RMD ") + dir + QLatin1String("\r\n"))));
}

/*!
    Renames the file called \a oldname to \a newname on the server.

    The function does not block and returns immediately. The command
    is scheduled, and its execution is performed asynchronously. The
    function returns a unique identifier which is passed by
    commandStarted() and commandFinished().

    When the command is started the commandStarted() signal is
    emitted. When it is finished the commandFinished() signal is
    emitted.

    \sa commandStarted() commandFinished()
*/
int QFtp::rename(const QString &oldname, const QString &newname)
{
    QStringList cmds;
    cmds << QLatin1String("RNFR ") + oldname + QLatin1String("\r\n");
    cmds << QLatin1String("RNTO ") + newname + QLatin1String("\r\n");
    return d->addCommand(new QFtpCommand(Rename, cmds));
}

/*!
    Sends the raw FTP command \a command to the FTP server. This is
    useful for low-level FTP access. If the operation you wish to
    perform has an equivalent QFtp function, we recommend using the
    function instead of raw FTP commands since the functions are
    easier and safer.

    The function does not block and returns immediately. The command
    is scheduled, and its execution is performed asynchronously. The
    function returns a unique identifier which is passed by
    commandStarted() and commandFinished().

    When the command is started the commandStarted() signal is
    emitted. When it is finished the commandFinished() signal is
    emitted.

    \sa rawCommandReply() commandStarted() commandFinished()
*/
int QFtp::rawCommand(const QString &command)
{
    QString cmd = command.trimmed() + QLatin1String("\r\n");
    return d->addCommand(new QFtpCommand(RawCommand, QStringList(cmd)));
}

/*!
    Returns the number of bytes that can be read from the data socket
    at the moment.

    \sa get() readyRead() read() readAll()
*/
qint64 QFtp::bytesAvailable() const
{
    return d->pi.dtp.bytesAvailable();
}

/*! \fn qint64 QFtp::readBlock(char *data, quint64 maxlen)

    Use read() instead.
*/

/*!
    Reads \a maxlen bytes from the data socket into \a data and
    returns the number of bytes read. Returns -1 if an error occurred.

    \sa get() readyRead() bytesAvailable() readAll()
*/
qint64 QFtp::read(char *data, qint64 maxlen)
{
    return d->pi.dtp.read(data, maxlen);
}

/*!
    Reads all the bytes available from the data socket and returns
    them.

    \sa get() readyRead() bytesAvailable() read()
*/
QByteArray QFtp::readAll()
{
    return d->pi.dtp.readAll();
}

/*!
    Aborts the current command and deletes all scheduled commands.

    If there is an unfinished command (i.e. a command for which the
    commandStarted() signal has been emitted, but for which the
    commandFinished() signal has not been emitted), this function
    sends an \c ABORT command to the server. When the server replies
    that the command is aborted, the commandFinished() signal with the
    \c error argument set to \c true is emitted for the command. Due
    to timing issues, it is possible that the command had already
    finished before the abort request reached the server, in which
    case, the commandFinished() signal is emitted with the \c error
    argument set to \c false.

    For all other commands that are affected by the abort(), no
    signals are emitted.

    If you don't start further FTP commands directly after the
    abort(), there won't be any scheduled commands and the done()
    signal is emitted.

    \warning Some FTP servers, for example the BSD FTP daemon (version
    0.3), wrongly return a positive reply even when an abort has
    occurred. For these servers the commandFinished() signal has its
    error flag set to \c false, even though the command did not
    complete successfully.

    \sa clearPendingCommands()
*/
void QFtp::abort()
{
    if (d->pending.isEmpty())
        return;

    clearPendingCommands();
    d->pi.abort();
}

/*!
    Returns the identifier of the FTP command that is being executed
    or 0 if there is no command being executed.

    \sa currentCommand()
*/
int QFtp::currentId() const
{
    if (d->pending.isEmpty())
        return 0;
    return d->pending.first()->id;
}

/*!
    Returns the command type of the FTP command being executed or \c
    None if there is no command being executed.

    \sa currentId()
*/
QFtp::Command QFtp::currentCommand() const
{
    if (d->pending.isEmpty())
        return None;
    return d->pending.first()->command;
}

/*!
    Returns the QIODevice pointer that is used by the FTP command to read data
    from or store data to. If there is no current FTP command being executed or
    if the command does not use an IO device, this function returns 0.

    This function can be used to delete the QIODevice in the slot connected to
    the commandFinished() signal.

    \sa get() put()
*/
QIODevice* QFtp::currentDevice() const
{
    if (d->pending.isEmpty())
        return 0;
    QFtpCommand *c = d->pending.first();
    if (c->is_ba)
        return 0;
    return c->data.dev;
}

/*!
    Returns true if there are any commands scheduled that have not yet
    been executed; otherwise returns false.

    The command that is being executed is \e not considered as a
    scheduled command.

    \sa clearPendingCommands() currentId() currentCommand()
*/
bool QFtp::hasPendingCommands() const
{
    return d->pending.count() > 1;
}

/*!
    Deletes all pending commands from the list of scheduled commands.
    This does not affect the command that is being executed. If you
    want to stop this as well, use abort().

    \sa hasPendingCommands() abort()
*/
void QFtp::clearPendingCommands()
{
    // delete all entires except the first one
    while (d->pending.count() > 1)
        delete d->pending.takeLast();
}

/*!
    Returns the current state of the object. When the state changes,
    the stateChanged() signal is emitted.

    \sa State stateChanged()
*/
QFtp::State QFtp::state() const
{
    return d->state;
}

/*!
    Returns the last error that occurred. This is useful to find out
    what went wrong when receiving a commandFinished() or a done()
    signal with the \c error argument set to \c true.

    If you start a new command, the error status is reset to \c NoError.
*/
QFtp::Error QFtp::error() const
{
    return d->error;
}

/*!
    Returns a human-readable description of the last error that
    occurred. This is useful for presenting a error message to the
    user when receiving a commandFinished() or a done() signal with
    the \c error argument set to \c true.

    The error string is often (but not always) the reply from the
    server, so it is not always possible to translate the string. If
    the message comes from Qt, the string has already passed through
    tr().
*/
QString QFtp::errorString() const
{
    return d->errorString;
}

/*! \internal
*/
void QFtpPrivate::_q_startNextCommand()
{
    Q_Q(QFtp);
    if (pending.isEmpty())
        return;
    QFtpCommand *c = pending.first();

    error = QFtp::NoError;
    errorString = QT_TRANSLATE_NOOP(QFtp, QLatin1String("Unknown error"));

    if (q->bytesAvailable())
        q->readAll(); // clear the data
    emit q->commandStarted(c->id);

    // Proxy support, replace the Login argument in place, then fall
    // through.
    if (c->command == QFtp::Login && !proxyHost.isEmpty()) {
        QString loginString = c->rawCmds.first().trimmed();
        loginString += QLatin1Char('@') + host;
        if (port && port != 21)
            loginString += QLatin1Char(':') + QString::number(port);
        loginString += QLatin1String("\r\n");
        c->rawCmds[0] = loginString;
    }

    if (c->command == QFtp::SetTransferMode) {
        _q_piFinished(QLatin1String("Transfer mode set"));
    } else if (c->command == QFtp::SetProxy) {
        proxyHost = c->rawCmds[0];
        proxyPort = c->rawCmds[1].toUInt();
        c->rawCmds.clear();
        _q_piFinished(QLatin1String("Proxy set to ") + proxyHost + QLatin1Char(':') + QString::number(proxyPort));
    } else if (c->command == QFtp::ConnectToHost) {
#ifndef QT_NO_BEARERMANAGEMENT
        //copy network session down to the PI
        pi.setProperty("_q_networksession", q->property("_q_networksession"));
#endif
        if (!proxyHost.isEmpty()) {
            host = c->rawCmds[0];
            port = c->rawCmds[1].toUInt();
            pi.connectToHost(proxyHost, proxyPort, connectionMode); // 使用代理地址发起连接时仍传递请求的安全模式，避免模式在排队执行阶段丢失。
        } else {
            pi.connectToHost(c->rawCmds[0], c->rawCmds[1].toUInt(), connectionMode); // 将排队命令中的主机、端口与保存的安全模式一起交给协议连接层。
        }
    } else {
        if (c->command == QFtp::Put) {
            if (c->is_ba) {
                pi.dtp.setData(c->data.ba);
                pi.dtp.setBytesTotal(c->data.ba->size());
            } else if (c->data.dev && (c->data.dev->isOpen() || c->data.dev->open(QIODevice::ReadOnly))) {
                pi.dtp.setDevice(c->data.dev);
                if (c->data.dev->isSequential()) {
                    pi.dtp.setBytesTotal(0);
                    pi.dtp.connect(c->data.dev, SIGNAL(readyRead()), SLOT(dataReadyRead()));
                    pi.dtp.connect(c->data.dev, SIGNAL(readChannelFinished()), SLOT(dataReadyRead()));
                } else {
                    pi.dtp.setBytesTotal(c->data.dev->size());
                }
            }
        } else if (c->command == QFtp::Get) {
            if (!c->is_ba && c->data.dev) {
                pi.dtp.setDevice(c->data.dev);
            }
        } else if (c->command == QFtp::Close) {
            state = QFtp::Closing;
            emit q->stateChanged(state);
        }
        pi.sendCommands(c->rawCmds);
    }
}

/*! \internal
*/
void QFtpPrivate::_q_piFinished(const QString&)
{
    if (pending.isEmpty())
        return;
    QFtpCommand *c = pending.first();

    if (c->command == QFtp::Close) {
        // The order of in which the slots are called is arbitrary, so
        // disconnect the SIGNAL-SIGNAL temporary to make sure that we
        // don't get the commandFinished() signal before the stateChanged()
        // signal.
        if (state != QFtp::Unconnected) {
            close_waitForStateChange = true;
            return;
        }
    }
    emit q_func()->commandFinished(c->id, false);
    pending.removeFirst();

    delete c;

    if (pending.isEmpty()) {
        emit q_func()->done(false);
    } else {
        _q_startNextCommand();
    }
}

/*! \internal
*/
void QFtpPrivate::_q_piError(int errorCode, const QString &text)
{
    Q_Q(QFtp);

    if (pending.isEmpty()) {
        qWarning("QFtpPrivate::_q_piError was called without pending command!");
        return;
    }

    QFtpCommand *c = pending.first();

    // non-fatal errors
    if (c->command == QFtp::Get && pi.currentCommand().startsWith(QLatin1String("SIZE "))) {
        pi.dtp.setBytesTotal(0);
        return;
    } else if (c->command==QFtp::Put && pi.currentCommand().startsWith(QLatin1String("ALLO "))) {
        return;
    }

    error = QFtp::Error(errorCode);
    switch (q->currentCommand()) {
        case QFtp::ConnectToHost:
            errorString = QString::fromLatin1(QT_TRANSLATE_NOOP("QFtp", "Connecting to host failed:\n%1"))
                          .arg(text);
            break;
        case QFtp::Login:
            errorString = QString::fromLatin1(QT_TRANSLATE_NOOP("QFtp", "Login failed:\n%1"))
                          .arg(text);
            break;
        case QFtp::List:
            errorString = QString::fromLatin1(QT_TRANSLATE_NOOP("QFtp", "Listing directory failed:\n%1"))
                          .arg(text);
            break;
        case QFtp::Cd:
            errorString = QString::fromLatin1(QT_TRANSLATE_NOOP("QFtp", "Changing directory failed:\n%1"))
                          .arg(text);
            break;
        case QFtp::Get:
            errorString = QString::fromLatin1(QT_TRANSLATE_NOOP("QFtp", "Downloading file failed:\n%1"))
                          .arg(text);
            break;
        case QFtp::Put:
            errorString = QString::fromLatin1(QT_TRANSLATE_NOOP("QFtp", "Uploading file failed:\n%1"))
                          .arg(text);
            break;
        case QFtp::Remove:
            errorString = QString::fromLatin1(QT_TRANSLATE_NOOP("QFtp", "Removing file failed:\n%1"))
                          .arg(text);
            break;
        case QFtp::Mkdir:
            errorString = QString::fromLatin1(QT_TRANSLATE_NOOP("QFtp", "Creating directory failed:\n%1"))
                          .arg(text);
            break;
        case QFtp::Rmdir:
            errorString = QString::fromLatin1(QT_TRANSLATE_NOOP("QFtp", "Removing directory failed:\n%1"))
                          .arg(text);
            break;
        default:
            errorString = text;
            break;
    }

    pi.clearPendingCommands();
    q->clearPendingCommands();
    emit q->commandFinished(c->id, true);

    pending.removeFirst();
    delete c;
    if (pending.isEmpty())
        emit q->done(true);
    else
        _q_startNextCommand();
}

/*! \internal
*/
void QFtpPrivate::_q_piConnectState(int connectState)
{
    state = QFtp::State(connectState);
    emit q_func()->stateChanged(state);
    if (close_waitForStateChange) {
        close_waitForStateChange = false;
        _q_piFinished(QLatin1String(QT_TRANSLATE_NOOP("QFtp", "Connection closed")));
    }
}

/*! \internal
*/
void QFtpPrivate::_q_piFtpReply(int code, const QString &text)
{
    if (q_func()->currentCommand() == QFtp::RawCommand) {
        pi.rawCommand = true;
        emit q_func()->rawCommandReply(code, text);
    }
}

/*!
    Destructor.
*/
QFtp::~QFtp()
{
    abort();
    close();
}

QT_END_NAMESPACE

#include "qftp.moc"

#include "moc_qftp.cpp"

#endif // QT_NO_FTP
