import React, { useState, useRef, useEffect } from 'react';
import axios from 'axios';
import { MessageSquare, X, Send, Bot, User } from 'lucide-react';

import MarkdownRenderer from './MarkdownRenderer';
import { API_BASE_URL } from '../config';

export default function AIChatbot({ scanId }) {
  const [isOpen, setIsOpen] = useState(false);
  const [messages, setMessages] = useState([
    { sender: 'bot', text: 'Hi! I am your DevSecOps AI Assistant. Ask me anything about workflow security, Docker linters, secret rotation, or dependency fixes!' }
  ]);
  const [inputText, setInputText] = useState('');
  const [loading, setLoading] = useState(false);
  const messagesEndRef = useRef(null);

  const scrollToBottom = () => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  };

  useEffect(() => {
    scrollToBottom();
  }, [messages]);

  const handleSend = async (e) => {
    e.preventDefault();
    if (!inputText) return;
    const text = inputText.trim();
    if (!text) return;
    
    setInputText('');
    setMessages(prev => [...prev, { sender: 'user', text }]);
    setLoading(true);

    try {
      const token = localStorage.getItem('token');
      const response = await axios.post(
        `${API_BASE_URL}/api/chat`,
        {
          question: text,
          scan_id: scanId || null,
        },
        {
          headers: { Authorization: `Bearer ${token}` }
        }
      );
      
      setMessages(prev => [...prev, { sender: 'bot', text: response.data.response }]);
    } catch (err) {
      setMessages(prev => [...prev, { sender: 'bot', text: 'Sorry, I failed to process your request. Please ensure the backend server is running and your API key is configured.' }]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed bottom-6 right-6 z-50">
      {/* Floating Bubble Button */}
      {!isOpen && (
        <button
          onClick={() => setIsOpen(true)}
          className="w-14 h-14 bg-[#14243A] hover:bg-[#233E5D] border border-[#527DA5]/40 rounded-full flex items-center justify-center text-white shadow-xl shadow-[#14243A]/30 hover:scale-105 transition-all focus:outline-none"
        >
          <MessageSquare className="w-6 h-6" />
        </button>
      )}

      {/* Chat Window */}
      {isOpen && (
        <div className="w-96 h-[500px] bg-white border border-[#DCE7F3] rounded-2xl flex flex-col shadow-2xl shadow-[#14243A]/20 overflow-hidden animate-in fade-in slide-in-from-bottom-8 duration-200">
          
          {/* Header */}
          <div className="bg-[#14243A] border-b border-[#233E5D] p-4 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <div className="w-8 h-8 bg-[#527DA5] rounded-lg flex items-center justify-center">
                <Bot className="w-5 h-5 text-white" />
              </div>
              <div>
                <h3 className="font-semibold text-sm text-white">Sphere Assistant</h3>
                <p className="text-[10px] text-emerald-400">Online &amp; Ready</p>
              </div>
            </div>
            <button
              onClick={() => setIsOpen(false)}
              className="text-[#DCE7F3]/70 hover:text-white transition-colors focus:outline-none"
            >
              <X className="w-5 h-5" />
            </button>
          </div>

          {/* Messages Area */}
          <div className="flex-1 overflow-y-auto p-4 space-y-4 bg-[#F5F7FA]">
            {messages.map((msg, idx) => (
              <div
                key={idx}
                className={`flex gap-2.5 max-w-[85%] ${
                  msg.sender === 'user' ? 'ml-auto flex-row-reverse' : ''
                }`}
              >
                <div
                  className={`w-7 h-7 rounded-full flex items-center justify-center text-white shrink-0 ${
                    msg.sender === 'user' ? 'bg-[#527DA5]' : 'bg-[#14243A]'
                  }`}
                >
                  {msg.sender === 'user' ? (
                    <User className="w-4 h-4" />
                  ) : (
                    <Bot className="w-4 h-4" />
                  )}
                </div>
                <div
                  className={`rounded-2xl p-3 text-xs leading-relaxed ${
                    msg.sender === 'user'
                      ? 'bg-[#DCE7F3]/60 border border-[#527DA5]/35 text-[#14243A]'
                      : 'bg-white border border-[#DCE7F3] text-[#14243A]'
                  }`}
                >
                  {msg.sender === 'user' ? (
                    msg.text
                  ) : (
                    <MarkdownRenderer content={msg.text} />
                  )}
                </div>
              </div>
            ))}
            
            {loading && (
              <div className="flex gap-2.5 max-w-[85%]">
                <div className="w-7 h-7 rounded-full bg-[#14243A] flex items-center justify-center text-white shrink-0">
                  <Bot className="w-4 h-4" />
                </div>
                <div className="bg-white border border-[#DCE7F3] rounded-2xl p-3 text-xs text-[#527DA5]">
                  Typing...
                </div>
              </div>
            )}
            
            <div ref={messagesEndRef} />
          </div>

          {/* Input Form */}
          <form onSubmit={handleSend} className="p-3 border-t border-[#DCE7F3] bg-white flex gap-2">
            <input
              type="text"
              className="flex-1 bg-[#F5F7FA] border border-[#DCE7F3] rounded-xl px-3 py-2 text-xs text-[#14243A] placeholder-[#233E5D]/45 focus:outline-none focus:border-[#527DA5] transition-colors"
              placeholder="Ask a question..."
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
            />
            <button
              type="submit"
              disabled={loading}
              className="bg-[#527DA5] hover:bg-[#233E5D] text-white rounded-xl p-2 flex items-center justify-center shadow-sm active:scale-95 transition-all"
            >
              <Send className="w-4 h-4" />
            </button>
          </form>
        </div>
      )}
    </div>
  );
}
