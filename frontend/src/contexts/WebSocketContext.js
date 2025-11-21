import React, { createContext, useContext, useEffect, useState } from 'react';
import { io } from 'socket.io-client';
import { useAuth } from './AuthContext';
import toast from 'react-hot-toast';

const WebSocketContext = createContext();

export const useWebSocket = () => {
  const context = useContext(WebSocketContext);
  if (!context) {
    throw new Error('useWebSocket must be used within a WebSocketProvider');
  }
  return context;
};

export const WebSocketProvider = ({ children }) => {
  const [socket, setSocket] = useState(null);
  const [connected, setConnected] = useState(false);
  const { token } = useAuth();

  useEffect(() => {
    if (token) {
      const newSocket = io(process.env.REACT_APP_NODE_API_URL || 'http://localhost:3000', {
        auth: { token }
      });

      newSocket.on('connect', () => {
        setConnected(true);
        console.log('WebSocket connected');
      });

      newSocket.on('disconnect', () => {
        setConnected(false);
        console.log('WebSocket disconnected');
      });

      newSocket.on('scan-update', (data) => {
        toast.success(`Scan ${data.scanId}: ${data.update.status}`, {
          duration: 3000
        });
      });

      newSocket.on('critical-alert', (data) => {
        toast.error(`Critical Alert: ${data.count} high/critical vulnerabilities found!`, {
          duration: 5000
        });
      });

      setSocket(newSocket);

      return () => {
        newSocket.close();
      };
    }
  }, [token]);

  const joinScanRoom = (scanId) => {
    if (socket) {
      socket.emit('join-scan-room', scanId);
    }
  };

  const value = {
    socket,
    connected,
    joinScanRoom
  };

  return (
    <WebSocketContext.Provider value={value}>
      {children}
    </WebSocketContext.Provider>
  );
};
